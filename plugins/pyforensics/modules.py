"""Module inventory of a CPython interpreter (3.8-3.15): ``sys.modules`` and,
optionally, module objects that are alive but no longer listed there.

For every entry: the key, the module object, how it was loaded and where from.

* **Kind** from ``__spec__`` / ``__loader__`` / ``__file__``: ``builtin`` (compiled
  into the interpreter), ``frozen``, ``extension`` (shared object), ``source`` (.py),
  ``bytecode`` (.pyc only), ``namespace`` (package without a file), ``c-module`` (no
  spec or file but a ``PyModuleDef``: created by C code, e.g. ``sys.monitoring``),
  ``dynamic`` (no spec, no file, no ``PyModuleDef``: created at run time from Python
  with ``types.ModuleType`` / ``exec``),
  ``other`` (a spec origin that is not a path, e.g. ``<string>``).
* **Tier** of the file (``libpaths``): ``stdlib`` / ``site`` / ``app`` (any other path).
* **Alias**: the module's own ``__name__`` when it differs from its key (``os.path``
  -> ``posixpath``; informational).
* **Notes** (anomalies): the entry is not a module object (namespace substitution); a module with
  a standard-library name (``sys.stdlib_module_names``, 3.10+) loaded from outside
  the standard library (shadowing); ``__file__`` and ``__spec__.origin`` disagree; a
  loader named like importlib's ``BuiltinImporter`` / ``FrozenImporter`` that cannot be it
  (an instance instead of the class, or a "built-in" module with a source file).
* ``hidden`` (``--hidden``): module objects on the GC lists that no ``sys.modules``
  value refers to - removed from ``sys.modules`` after import, never inserted, or
  replaced (the key now points to another object).
* ``--verify`` (``FileVerifier``): the module's live code objects against its ``.py`` and
  ``.pyc`` in the OS file cache; see ``filecheck`` for what each comparison can tell.
  Default arguments and module constants are compared with the literals of the source, and functions running code of another file
  than their module's are named.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, FrozenSet, Iterator, List, Optional, Set, Tuple

from . import code as pycode
from . import filecheck, heapwalk, lines, marshal_fmt
from . import paths
from .libpaths import LibPaths, lib_paths
from .memory import Mem, is_canonical_user_ptr
from .runtime import InterpreterInfo, RuntimeInfo
from .values import ValueReader

MAX_MODULES = 1 << 14
MAX_BASES = 32
DUNDERS = ("__name__", "__file__", "__spec__", "__loader__", "__path__", "__cached__", "__package__")
BUILTIN_LOADERS = ("BuiltinImporter",)
FROZEN_LOADERS = ("FrozenImporter",)


@dataclass
class ModuleEntry:
    key: str
    address: int
    listed: bool = True  # present in sys.modules
    type_name: str = ""
    name: Optional[str] = None  # module's own __name__
    kind: str = ""
    tier: str = ""
    file: Optional[str] = None
    origin: Optional[str] = None
    cached: Optional[str] = None  # __cached__
    loader: str = ""
    package: bool = False
    alias: Optional[str] = None
    notes: List[str] = field(default_factory=list)


class ModuleInventory:
    def __init__(self, mem: Mem, rt: RuntimeInfo, interp: InterpreterInfo, values: Optional[ValueReader] = None):
        self.mem, self.rt, self.interp = mem, rt, interp
        self.v = values or ValueReader(mem, rt)
        self.md_dict = self.v.f("module_object", "md_dict")
        self.md_name = self.v.f("module_object", "md_name")
        self.md_def = self.v.f("module_object", "md_def")
        self.tp_base = self.v.f("type_object", "tp_base")
        self.t_module = next((a for a, n in self.v.types.by_addr.items() if n == "module"), None)
        self.lp: LibPaths = lib_paths(mem, rt, interp)
        self.stdlib_names = self._stdlib_names()

    # ------------------------------------------------------------- helpers --
    def _stdlib_names(self) -> Set[str]:
        if not self.interp.sysdict:
            return set()
        for k, v in self.v.dict_items(self.interp.sysdict, 1 << 12):
            if self.v.str_(k, 64) == "stdlib_module_names":
                return {s for s in (self.v.str_(x, 128) for x in self.v.set_items(v)) if s}
        return set()

    def is_module(self, obj: int) -> bool:
        t, n = self.v.type_of(obj), 0
        while is_canonical_user_ptr(t) and n < MAX_BASES:
            if t == self.t_module:
                return True
            t, n = self.mem.ptr(t + self.tp_base), n + 1
        return False

    def _dunders(self, mod: int) -> Dict[str, int]:
        d = self.mem.ptr(mod + self.md_dict)
        if not is_canonical_user_ptr(d):
            return {}
        out = {}
        for k, v in self.v.dict_items(d, MAX_MODULES):
            ks = self.v.str_(k, 32)
            if ks in DUNDERS:
                out[ks] = v
                if len(out) == len(DUNDERS):
                    break
        return out

    def _obj_name(self, p: Optional[int]) -> str:
        """Class name of a loader: the type itself (BuiltinImporter) or its instance's type."""
        if not is_canonical_user_ptr(p) or p in self.v.singletons:
            return ""
        own = self.v.types.name(p)
        return own if own is not None else (self.v.type_name(p) or "")

    def _text(self, p: Optional[int]) -> Optional[str]:
        return self.v.str_(p, 1024) if is_canonical_user_ptr(p) and self.v.type_name(p) == "str" else None

    # ------------------------------------------------------------ describe --
    def describe(self, key: str, mod: int, listed: bool = True) -> ModuleEntry:
        t = self.v.type_of(mod)
        e = ModuleEntry(key, mod, listed, type_name=self.v.type_name(mod) or (f"type@{t:#x}" if t else "?"))
        if not self.is_module(mod):
            e.kind = "not-a-module"
            e.notes.append(f"sys.modules value is a {e.type_name}, not a module")
            return e
        e.name = self.v.str_(self.mem.ptr(mod + self.md_name), 256) if self.md_name is not None else None
        d = self._dunders(mod)
        e.name = self._text(d.get("__name__")) or e.name
        e.file = self._text(d.get("__file__"))
        e.cached = self._text(d.get("__cached__"))
        e.package = "__path__" in d
        spec = d.get("__spec__")
        spec_attrs = dict(self.v.instance_attrs(spec)) if is_canonical_user_ptr(spec) and spec not in self.v.singletons else {}
        e.origin = self._text(spec_attrs.get("origin"))
        e.loader = self._obj_name(d.get("__loader__")) or self._obj_name(spec_attrs.get("loader"))
        if e.loader in BUILTIN_LOADERS + FROZEN_LOADERS:  # importlib uses the classes themselves
            ld = next((x for x in (d.get("__loader__"), spec_attrs.get("loader")) if self._obj_name(x)), None)
            if ld and not self.v.types.is_type_object(ld):
                e.notes.append(f"loader is an instance of a class named {e.loader}; importlib uses the class itself")
        path = e.file or (e.origin if paths.is_file_path(e.origin) else None)
        if e.loader in BUILTIN_LOADERS and path:
            e.notes.append("loaded by a BuiltinImporter, but built-in modules have no file")
        if e.loader in BUILTIN_LOADERS or e.origin == "built-in":
            e.kind = "builtin"
        elif e.loader in FROZEN_LOADERS or e.origin == "frozen":
            e.kind = "frozen"
        elif path and path.endswith((".so", ".pyd")):
            e.kind = "extension"
        elif path and path.endswith(".py"):
            e.kind = "source"
        elif path and path.endswith(".pyc"):
            e.kind = "bytecode"
        elif e.package and not path:
            e.kind = "namespace"
        elif not spec_attrs and not path:
            has_def = self.md_def is not None and self.mem.ptr(mod + self.md_def)
            e.kind = "c-module" if has_def else "dynamic"
        else:
            e.kind = "other"
        if path:
            e.tier = self.lp.tier(path) or "app"
        if e.name and e.name != key and listed:
            e.alias = e.name
        top = key.split(".")[0]
        if (self.stdlib_names and top in self.stdlib_names and e.kind in ("source", "bytecode", "extension")
                and e.tier != "stdlib"):
            e.notes.append(f"standard-library name loaded from {e.tier} path")
        if e.file and paths.is_file_path(e.origin) and e.file != e.origin:
            e.notes.append(f"__spec__.origin is {e.origin!r}")
        if e.kind == "dynamic":
            e.notes.append("no __spec__ and no __file__ (created at run time)")
        return e

    # ------------------------------------------------------------- iterate --
    def listed(self) -> Iterator[ModuleEntry]:
        if not is_canonical_user_ptr(self.interp.modules):
            return
        for k, v in self.v.dict_items(self.interp.modules, MAX_MODULES):
            key = self.v.str_(k, 256)
            if key is None:
                key = f"<non-str key {self.v.render(k, 0)}>"
            yield self.describe(key, v)

    def hidden(self, listed: Dict[str, int]) -> Iterator[ModuleEntry]:
        """Module objects on the GC lists that are not a ``sys.modules`` value
        (``listed``: key -> object of the ``sys.modules`` entries)."""
        values = set(listed.values())
        for obj in heapwalk.gc_objects(self.mem, self.rt, self.interp):
            if obj.address in values or not self.is_module(obj.address):
                continue
            name = self.v.str_(self.mem.ptr(obj.address + self.md_name), 256) if self.md_name is not None else None
            e = self.describe(name or "?", obj.address, listed=False)
            if name in listed:
                e.notes.insert(0, f"sys.modules[{name!r}] now points to another object ({listed[name]:#x})")
            elif e.kind != "c-module":
                e.notes.insert(0, "module object not in sys.modules")
            yield e


class FileVerifier:
    """Compares the code of one process's modules with their files in the OS file cache."""

    def __init__(self, analyzer: pycode.CodeAnalyzer, reader, pairs: Optional[dict] = None):
        self.ca, self.reader = analyzer, reader
        self.pairs = {} if pairs is None else pairs  # .pyc / .py comparisons, shared by the processes of a run
        analyzer.adaptive = True
        table = pycode.opcode_table(analyzer.rt.version) or {}
        self.ops = filecheck.Opcodes(
            analyzer.deopt, analyzer.caches, {int(k): v for k, v in table.get("instrumented", {}).items()},
            frozenset(table.get("opaque", ())))
        v = analyzer.rt.version
        self.lib = f"/lib/python{v.major}.{v.minor}/"
        image = analyzer.rt.image or ""
        self.prefix = paths.dirname(paths.dirname(image)) if image.startswith("/") else ""
        self.stdlib = lib_paths(analyzer.mem, analyzer.rt).stdlib
        self.version = (v.major, v.minor)
        self.table = "linetable310" if self.version == (3, 10) else "lnotab" if self.version < (3, 10) else "locations"
        self.v = ValueReader(analyzer.mem, analyzer.rt)
        self._functions: Optional[Tuple[Dict[str, List[int]], Dict[int, List[int]]]] = None
        self.by_file: Dict[str, List[int]] = {}
        for addr in analyzer.objects_of_type(analyzer.t_code):
            ci = analyzer.read_code(addr)
            if ci is not None and ci.state == "live" and not ci.in_image and not ci.filename.startswith("<"):
                self.by_file.setdefault(ci.filename, []).append(addr)

    def _read(self, path: str) -> filecheck.CachedFile:
        """The cached file. If the interpreter's own prefix is a symbolic link that can no longer
        be read (uv's ``cpython-3.10-...``), the mapped image tells where it leads."""
        f = self.reader.read(path)
        link = f.broken_link
        if link and self.prefix and link + self.lib in self.stdlib and path.startswith(link + self.lib):
            f = self.reader.read(self.prefix + path[len(link):])
        return f

    def _codes(self, filename: str) -> Tuple[List[marshal_fmt.Code], int]:
        """Rebuilt code objects of a file and how many could not be read."""
        out, lost = [], 0
        self.ca._memo, self.ca._budget, self.ca._lost = {}, pycode.MAX_CONSTS, None
        for addr in self.by_file.get(filename, ()):
            try:
                out.append(self.ca.value_at(addr))
            except (marshal_fmt.MarshalError, TypeError, ValueError, RecursionError):
                lost += 1  # paged out, or reused memory that only looks like a code object
        return out, lost

    def _lines(self, c: marshal_fmt.Code) -> FrozenSet[int]:
        return lines.line_set(self.table, c.linetable, c.firstlineno)

    def _pyc_path(self, e: ModuleEntry) -> Optional[str]:
        if e.kind == "bytecode":
            return e.file or e.origin
        if e.cached:
            return e.cached
        if e.key == "__main__":  # run as a script: compiled from source every time
            return None
        path = e.file or e.origin
        sep = "\\" if paths.is_windows_path(path) else "/"
        stem = paths.basename(path).rsplit(".", 1)[0]
        return sep.join((paths.dirname(path), "__pycache__", f"{stem}.cpython-{self.version[0]}{self.version[1]}.pyc"))

    def verify(self, e: ModuleEntry) -> str:
        """Compare one module; differences go to ``e.notes``. Returns the *File check* text,
        ``py:<result> pyc:<result>``."""
        if e.kind not in ("source", "bytecode"):
            return "-"
        try:
            return self._verify(e)
        except (RecursionError, MemoryError, ValueError, TypeError) as err:  # damaged or hostile file
            return f"not compared ({type(err).__name__})"

    def _verify(self, e: ModuleEntry) -> str:
        path = e.file or e.origin
        py = self._read(path) if e.kind == "source" else None
        pyc_path = self._pyc_path(e)
        pyc_file = self._read(pyc_path) if pyc_path else None
        pyc, pyc_state = self._parse_pyc(pyc_file) if pyc_file else (None, "")
        readable = pyc is not None or py is not None and py.data is not None
        codes, lost = self._codes(pyc.code.filename if e.kind == "bytecode" and pyc else path) if readable else ([], 0)
        exact = filecheck.against_pyc(codes, pyc.code, self.ops) if pyc else None
        out = []
        if py is not None:
            state, seen, pair = _state(py), [], None
            if py.state == "absent":
                e.notes.append("the source file no longer exists")
            stale = self._stale(pyc, py) if pyc else None
            if stale:
                e.notes.append(stale)
            if py.data is not None:
                if pyc and not stale:
                    pair = self._compare_files(pyc_file, pyc, py)
                chk = self._source_check(codes, py, pair if exact and exact.result == "match" else None)
                if chk is None:
                    state = "not parsed"  # damaged, or syntax newer than the analysing Python's
                else:
                    seen = chk.diffs
                    state = self._report(e, "code naming this file vs. the cached .py", chk)
                    if chk.diffs and py.mtime is not None and py.changed is not None:
                        e.notes.append(f"the .py: modified {_utc(py.mtime)}, inode changed {_utc(py.changed)}")
            out.append(f"py:{state}")
            if pair is not None:
                rest = filecheck.Check("differs", pair.compared, [d for d in pair.diffs if d not in seen])
                if rest.diffs:
                    e.notes.append(filecheck.summary("cached .pyc vs. the cached .py", rest))
        if exact is not None:
            pyc_state = self._report(e, "code naming this file vs. the cached .pyc", exact)
            if exact.traced:
                e.notes.append(f"{exact.traced} code object(s) instrumented (sys.settrace / sys.monitoring)")
        if pyc_state:
            out.append(f"pyc:{pyc_state}")
        if py is not None:
            out += self._values(e, path, py)
        if lost:
            e.notes.append(f"{lost} code object(s) not readable, not compared")
        return " ".join(out)

    # ------------------------------------------- values and foreign code --
    def functions(self) -> Tuple[Dict[str, List[int]], Dict[int, List[int]]]:
        """Live function objects of the process: by the file of their code, and by globals."""
        if self._functions is None:
            by_file: Dict[str, List[int]] = {}
            by_globals: Dict[int, List[int]] = {}
            t_func = next((a for a, n in self.v.types.by_addr.items() if n == "function"), None)
            for interp in self.ca.rt.interpreters:
                for o in heapwalk.gc_objects(self.ca.mem, self.ca.rt, interp):
                    if t_func is None or self.v.type_of(o.address) != t_func:
                        continue
                    fname, _name, _line = self._code_id(o.address)
                    if fname:
                        by_file.setdefault(fname, []).append(o.address)
                        g = self.ca.mem.ptr(o.address + self.v.f("function_object", "func_globals"))
                        by_globals.setdefault(g or 0, []).append(o.address)
            self._functions = by_file, by_globals
        return self._functions

    def _code_id(self, fn: int) -> Tuple[Optional[str], Optional[str], Optional[int]]:
        code = self.ca.mem.ptr(fn + self.v.f("function_object", "func_code"))
        if not is_canonical_user_ptr(code):
            return None, None, None
        c = lambda n: self.v.f("code_object", n)  # noqa: E731
        return (self.v.str_(self.ca.mem.ptr(code + c("filename")), 1024), self.v.str_(self.ca.mem.ptr(code + c("name")), 256),
                self.ca.mem.i32(code + c("firstlineno")))

    def _value(self, addr: Optional[int]):
        """An immutable value from memory, or UNKNOWN (unreadable, or of another kind)."""
        try:
            v = self.ca.value_at(addr) if is_canonical_user_ptr(addr) else filecheck.UNKNOWN
        except (marshal_fmt.MarshalError, TypeError, ValueError, struct.error, RecursionError):
            return filecheck.UNKNOWN
        return v if filecheck._immutable(v) else filecheck.UNKNOWN

    def _defaults(self, fn: int) -> Optional[filecheck.Defaults]:
        """Default values of a live function; None if they cannot be read."""
        out = filecheck.Defaults()
        size = self.v.f("tuple_object", "ob_size")
        d = self.ca.mem.ptr(fn + self.v.f("function_object", "func_defaults"))
        if is_canonical_user_ptr(d) and self.v.type_name(d) == "tuple":
            out.values = tuple(self._value(x) for x in self.v.tuple_items(d, 256))
            if len(out.values) != self.ca.mem.i64(d + size):
                return None
        k = self.ca.mem.ptr(fn + self.v.f("function_object", "func_kwdefaults"))
        if is_canonical_user_ptr(k) and self.v.type_name(k) == "dict":
            out.keywords = {n: self._value(x) for n, x in self.v.str_dict(k, 256).items()}
        return out

    def _source_values(self, data: bytes) -> Optional[filecheck.SourceValues]:
        """Literals of a source file (parsed once per run), or None if it cannot be parsed."""
        key = ("values", hashlib.sha256(data).digest())
        if key not in self.pairs:
            try:
                src = filecheck.SourceTree(data)
                self.pairs[key] = filecheck.SourceValues(src.defaults(), src.constants())
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                self.pairs[key] = None
        return self.pairs[key]

    def _values(self, e: ModuleEntry, path: str, py: filecheck.CachedFile) -> List[str]:
        """Default arguments and constants against the source, and functions of the module that run
        code of another file. Only differences are reported."""
        out: List[str] = []
        by_file, by_globals = self.functions()
        md = self.ca.mem.ptr(e.address + self.v.f("module_object", "md_dict"))
        self.ca._memo, self.ca._budget, self.ca._lost = {}, pycode.MAX_CONSTS, None
        if py.data is not None:
            src = self._source_values(py.data)
            if src is not None:
                funcs = []
                for fn in by_file.get(path, ()):
                    _f, name, line = self._code_id(fn)
                    label = self.v.str_(self.ca.mem.ptr(fn + self.v.f("function_object", "func_qualname")), 256) or name
                    d = self._defaults(fn)
                    if d is not None:
                        funcs.append((name, line, label, d))
                live = self.v.str_dict(md, 1 << 16) if is_canonical_user_ptr(md) else {}
                consts = {}
                for name, (_v, _line, rx) in src.constants.items():
                    p = live.get(name)
                    if rx and is_canonical_user_ptr(p):  # re.Pattern: its text, through the type's member table
                        p = dict(self.v.slot_attrs(p, self.v.type_of(p) or 0)).get("pattern") \
                            if (self.v.type_name(p) or "").rsplit(".", 1)[-1] == "Pattern" else None
                    if p:
                        consts[name] = self._value(p)
                chk = filecheck.against_values(src, funcs, consts)
                if chk.diffs:
                    e.notes.append(filecheck.summary("values vs. the cached .py", chk, "default / constant value(s)"))
                    out.append(f"values:differs({len(chk.diffs)})")
        other = []
        for fn in by_globals.get(md or 0, ()):
            fname, name, line = self._code_id(fn)
            if paths.norm(fname) != paths.norm(path) and paths.is_file_path(fname) and paths.is_file_path(path):
                label = self.v.str_(self.ca.mem.ptr(fn + self.v.f("function_object", "func_qualname")), 256) or name
                other.append(f"{label} runs code of {fname}:{line}")
        if other:
            shown = "; ".join(sorted(other)[: filecheck.MAX_SHOWN])
            e.notes.append(f"{len(other)} function(s) of this module with code of another file: {shown}")
            out.append(f"other-file({len(other)})")
        return out

    def _parse_pyc(self, f: filecheck.CachedFile) -> Tuple[Optional[filecheck.Pyc], str]:
        if f.data is None:
            return None, _state(f)
        try:
            return filecheck.parse_pyc(f.data, self.version, self.ca.magic), ""
        except marshal_fmt.MarshalError as err:
            # length unknown (Windows): the resident pages end before the marshal stream
            cut = f.size is None and str(err).startswith(("truncated", "bad length"))
            return None, f"partial {f.pages}" if cut else "not parsed"

    def _source_check(self, codes, py: filecheck.CachedFile, pair: Optional[filecheck.Check]):
        """Code in memory against the source; None if the source cannot be parsed. ``pair``:
        what the ``.pyc`` showed against it, valid for memory when that equals the ``.pyc``."""
        if pair is not None:
            here = {(c.name, c.firstlineno) for c in codes}
            diffs = [d for d, w in zip(pair.diffs, pair.where) if w in here]
            return filecheck.Check("differs" if diffs else "match", len(codes), diffs)
        try:
            src = filecheck.SourceTree(py.data)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return None
        return filecheck.against_source(codes, src, self._lines)

    def _compare_files(self, pyc_file, pyc: filecheck.Pyc, py: filecheck.CachedFile) -> Optional[filecheck.Check]:
        """The whole ``.pyc`` against the source it claims (once per pair of files: processes
        share most modules); None if the source cannot be parsed."""
        key = (hashlib.sha256(pyc_file.data).digest(), hashlib.sha256(py.data).digest())
        if key not in self.pairs:
            self.pairs[key] = self._source_check(list(pyc.code.walk()), py, None)
        return self.pairs[key]

    @staticmethod
    def _stale(pyc: filecheck.Pyc, py: filecheck.CachedFile) -> Optional[str]:
        """The ``.pyc`` header names another version of the source (size or modification time)."""
        if py.size is None or pyc.size is None:
            return None
        if pyc.size != py.size & 0xFFFFFFFF or py.mtime is not None and pyc.mtime != int(py.mtime) & 0xFFFFFFFF:
            return f"the .pyc was compiled from another version of the .py (size {pyc.size}, now {py.size})"
        return None

    @staticmethod
    def _report(e: ModuleEntry, what: str, chk: filecheck.Check) -> str:
        if not chk.compared:
            return "no code in memory"
        if chk.diffs:
            e.notes.append(filecheck.summary(what, chk))
        return f"{chk.result}({chk.compared})"


def _state(f: filecheck.CachedFile) -> str:
    return {"unknown": "not found", "partial": f"partial {f.pages}"}.get(f.state, f.state)


def _utc(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
