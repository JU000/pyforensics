"""Type-independent identification of CPython objects (python.structural).

Plugins that enumerate modules / functions / classes by ``ob_type`` or
``tp_name`` can be misled by changing those fields. Here objects are
identified by *layout invariants* instead, and the claimed type is compared
with what the structure says:

* **module structure**: ``md_dict`` is a dict and ``md_name`` is a str equal
  to the dict's ``__name__``.
* **function structure**: ``func_code`` is a code object, ``func_globals`` a
  dict, ``func_name`` a str.

Checks (taxonomy technique in brackets, our reading of the technique):

``type-pointer-swap``    [2.1] object has module/function structure but its
                         ``ob_type`` is neither that type nor a subclass of it.
``type-name-spoof``      [2.2] a heap type named like a built-in type
                         (``function``, ``module``...) or claiming
                         ``__module__ == 'builtins'``.
``module-mimic``         [2.3] a ``ModuleType`` subclass instance (or other
                         module-structured object) that is not in
                         ``sys.modules``.
``namespace-substitution`` [2.4] a ``sys.modules`` value that is not a module,
                         a module registered under another module's name, or
                         a module whose ``__builtins__`` is not the
                         interpreter's builtins. An object that a library package
                         puts under a name of its own is ``info``.
``dict-only-execution``  [1.12] a live function whose ``__globals__`` is not
                         the namespace of any module. Functions with the same code
                         (file, line, name) are one row that counts the copies: a
                         template engine that execs one template 300 times is one fact.
``code-provenance``      [-] a function whose ``co_filename`` names a library file it
                         cannot come from (see ``code_claim``): it lives in another
                         module, or in a namespace the import system did not make.
``finalizer-resurrection`` [1.15] an object still on a GC list whose
                         FINALIZED bit is set: its ``__del__`` ran and it
                         came back to life.
``string-defined-function`` [-] a function compiled from a string that is
                         defined at module level of a non-library module
                         (``exec`` of decoded source into a script's namespace),
                         or that runs with a library module's globals without
                         being part of it (a ``.pth`` line executed by ``site``).

Each finding carries the claimed type, what the structure says and a short
detail so an analyst can judge it. Benign producers that are known to trip a
check are labelled ``info`` rather than hidden: ``collections.namedtuple``, and
code generated on behalf of a module whose ``__file__`` is in the stdlib or in
an installed package directory (attrs, werkzeug, pydantic...; see libpaths).
``__module__`` and file names are attacker-controlled, so ``info`` is triage.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, Iterator, List, Optional, Set, Tuple

from . import paths
from .heapwalk import DictReader, GCObject, gc_objects
from .libpaths import lib_paths
from .memory import Mem, is_canonical_user_ptr
from . import lines
from .objects import BUILTIN_TYPES, Decoder, TypeResolver
from .runtime import InterpreterInfo, RuntimeInfo

BUILTIN_NAMES = set(BUILTIN_TYPES.values()) | {"code", "frame", "NoneType", "object"}
MAX_BASES = 64
MAX_NESTED_CODE = 1 << 12
MAX_COPIES = 8  # addresses listed for further functions with the same code
#: heap types CPython itself places in builtins
LEGIT_BUILTIN_HEAP_TYPES = {"ExceptionGroup", "BaseExceptionGroup"}


@dataclass
class Finding:
    check: str
    technique: str
    address: int
    claimed: str
    structure: str
    name: str
    detail: str
    severity: str = "suspicious"  # suspicious | info


TECHNIQUE = {
    "type-pointer-swap": "2.1", "type-name-spoof": "2.2", "module-mimic": "2.3",
    "namespace-substitution": "2.4", "dict-only-execution": "1.12", "finalizer-resurrection": "1.15",
}


class Structural:
    def __init__(self, mem: Mem, rt: RuntimeInfo, interp: InterpreterInfo):
        self.mem, self.rt, self.interp = mem, rt, interp
        self.o = rt.offsets
        self.types = TypeResolver(mem, rt)
        self.dec = Decoder(mem, rt, self.types)
        self.dicts = DictReader(mem, rt)
        sym = self.types.sym
        self.t_module, self.t_dict, self.t_func = sym("PyModule_Type"), sym("PyDict_Type"), sym("PyFunction_Type")
        self.t_code, self.t_str, self.t_type = sym("PyCode_Type"), sym("PyUnicode_Type"), sym("PyType_Type")
        self.ob_type = self.types.ob_type
        f = lambda s, n: self.o.get(s, n)  # noqa: E731
        self.md_dict, self.md_name = f("module_object", "md_dict"), f("module_object", "md_name")
        self.fn_code, self.fn_globals = f("function_object", "func_code"), f("function_object", "func_globals")
        self.fn_name, self.fn_qualname = f("function_object", "func_name"), f("function_object", "func_qualname")
        self.tp_base, self.tp_flags, self.tp_dict = f("type_object", "tp_base"), f("type_object", "tp_flags"), \
            f("type_object", "tp_dict")
        self.tp_finalize, self.tp_del = f("type_object", "tp_finalize"), f("type_object", "tp_del")
        self.heaptype = f("type_object", "flag_heaptype") or (1 << 9)
        self.code_file, self.co_firstlineno = f("code_object", "filename"), f("code_object", "firstlineno")
        self.module_names: Dict[int, Set[str]] = {}  # module -> {md_name, __name__}
        self.fn_module = f("function_object", "func_module")
        self._registered: Optional[Dict[str, int]] = None
        self.lp = None
        self._gitems: Dict[int, Dict[str, int]] = {}  # globals dict -> str items (cache)
        self._mod_by_dict: Optional[Dict[int, Tuple[str, int]]] = None
        self._claims: Dict[int, Optional[str]] = {}  # function -> code_claim (cache)
        self.t_bytes = sym("PyBytes_Type")

    # ----------------------------------------------------------- primitives --
    def _type_of(self, obj: int) -> Optional[int]:
        return self.mem.ptr(obj + self.ob_type)

    def _is(self, obj: Optional[int], t: Optional[int]) -> bool:
        return is_canonical_user_ptr(obj) and t is not None and self._type_of(obj) == t

    def _str(self, p: Optional[int], limit: int = 256) -> Optional[str]:
        return self.dec.str_at(p, limit) if is_canonical_user_ptr(p) else None

    def dict_str_items(self, d: int, limit: int = 1 << 16) -> Dict[str, int]:
        out = {}
        for k, v in self.dicts.items(d, limit):
            ks = self._str(k, 128)
            if ks is not None:
                out[ks] = v
        return out

    def subclass_of(self, t: Optional[int], base: Optional[int]) -> bool:
        seen = 0
        while is_canonical_user_ptr(t) and seen < MAX_BASES:
            if t == base:
                return True
            t = self.mem.ptr(t + self.tp_base)
            seen += 1
        return False

    def is_heap_type(self, t: int) -> bool:
        fl = self.mem.u64(t + self.tp_flags)
        return bool(fl is not None and fl & self.heaptype)

    # ------------------------------------------------------- signatures --
    def module_structure(self, obj: int) -> Optional[str]:
        """Module name if ``obj`` is laid out like a module (regardless of ob_type)."""
        md = self.mem.ptr(obj + self.md_dict)
        if not self._is(md, self.t_dict):
            return None
        name = self._str(self.mem.ptr(obj + self.md_name))
        if name is None:
            return None
        # md_name is set at creation; the namespace's __name__ may legitimately differ
        # (e.g. _frozen_importlib is importlib._bootstrap) - only require a str __name__.
        dname = self._str(self.dict_str_items(md, 4096).get("__name__"))
        if dname is None:
            return None
        self.module_names[obj] = {name, dname}
        return name

    def function_structure(self, obj: int) -> Optional[str]:
        if not self._is(self.mem.ptr(obj + self.fn_code), self.t_code):
            return None
        if not self._is(self.mem.ptr(obj + self.fn_globals), self.t_dict):
            return None
        return self._str(self.mem.ptr(obj + self.fn_qualname)) or self._str(self.mem.ptr(obj + self.fn_name))

    def _claimed(self, t: Optional[int]) -> str:
        return self.types.name(t) or (f"<{t:#x}>" if t else "<null>")

    # ------------------------------------------------------------ analysis --
    def analyse(self) -> List[Finding]:
        out: List[Finding] = []
        if self.o is None or not self.dicts.ok or self.md_dict is None or self.t_module is None:
            return out
        modules: Dict[int, str] = {}  # module object -> name (by structure)
        module_dicts: Dict[int, int] = {}  # md_dict -> module object
        functions: List[int] = []
        heap_types: Set[int] = set()
        resurrected: List[GCObject] = []
        for g in gc_objects(self.mem, self.rt, self.interp):
            obj = g.address
            t = self._type_of(obj)
            if not is_canonical_user_ptr(t):
                continue
            if g.finalized:
                resurrected.append(g)
            if self.subclass_of(t, self.t_type):  # a class object (metatype is type or a subclass)
                heap_types.add(obj)
                continue
            if t == self.t_func:
                functions.append(obj)
                continue
            mname = self.module_structure(obj)
            if mname is not None:
                modules[obj] = mname
                module_dicts[self.mem.ptr(obj + self.md_dict)] = obj
                if not self.subclass_of(t, self.t_module):
                    out.append(Finding("type-pointer-swap", "2.1", obj, self._claimed(t), "module", mname,
                                       f"ob_type={t:#x} is not ModuleType or a subclass"))
                continue
            if t != self.t_dict and self.fn_code is not None:
                fname = self.function_structure(obj)
                if fname is not None and not self.subclass_of(t, self.t_func):
                    out.append(Finding("type-pointer-swap", "2.1", obj, self._claimed(t), "function", fname,
                                       f"ob_type={t:#x} is not function"))
                    functions.append(obj)
        out += self._type_names(heap_types)
        out += self._sys_modules(modules)
        out += self._dict_only(functions, module_dicts, heap_types, modules)
        out += self._string_defined(functions, module_dicts, modules)
        out += self._foreign_code(functions, module_dicts)
        out += self._resurrected(resurrected)
        return out

    def _type_names(self, heap_types: Set[int]) -> Iterator[Finding]:
        builtin_addrs = set(self.types.by_addr)
        for t in sorted(heap_types):
            if t in builtin_addrs or not self.is_heap_type(t):
                continue
            name = self.types.name(t)
            if name is None:
                continue
            short = name.rsplit(".", 1)[-1]
            tdict = self.mem.ptr(t + self.tp_dict)
            modname = self._str(self.dict_str_items(tdict, 256).get("__module__")) if tdict else None
            if modname is None and "." in name:  # PyType_FromSpec: module taken from the spec name
                modname = name.rsplit(".", 1)[0]
            like_builtin = short in BUILTIN_NAMES
            claims_builtins = modname in (None, "builtins")
            if like_builtin and claims_builtins:
                yield Finding("type-name-spoof", "2.2", t, name, "heap type", name,
                              f"heap type named like built-in '{short}' and claiming module {modname!r}; "
                              f"the real built-in type is a static object")
            elif like_builtin:
                yield Finding("type-name-spoof", "2.2", t, name, "heap type", name,
                              f"heap type named like built-in '{short}' (__module__={modname!r})", "info")
            elif modname == "builtins" and name not in LEGIT_BUILTIN_HEAP_TYPES:
                yield Finding("type-name-spoof", "2.2", t, name, "heap type", name,
                              "heap type with __module__ 'builtins' (class body run without __name__ in "
                              "its globals, e.g. exec into a bare dict)", "info")

    def _sys_modules(self, modules: Dict[int, str]) -> Iterator[Finding]:
        sm = self.interp.modules
        if not self._is(sm, self.t_dict):
            return
        registered = self.dict_str_items(sm, 1 << 16)
        reg_values = set(registered.values())
        own_name = {v: k for k, v in registered.items() if k in self.module_names.get(v, ())}
        builtins_dict = self.interp.builtins
        builtins_mod = registered.get("builtins")
        for key, v in sorted(registered.items()):
            if v not in modules:
                vt = self._type_of(v)
                if self.module_structure(v) is None:
                    owner = self._stdlib_namespace_class(v, registered)
                    detail = f"sys.modules[{key!r}] holds a {self._claimed(vt)}"
                    if owner:
                        detail += f" defined by stdlib module {owner!r} (e.g. typing.io/typing.re on <=3.10)"
                    own = None if owner else self._own_package_class(key, vt) or self._extension_child(key, v, vt, modules)
                    if own:
                        detail += f" ({own})"
                    yield Finding("namespace-substitution", "2.4", v, self._claimed(vt), "not a module", key, detail,
                                  "info" if owner or own or self._claimed(vt) in ("NoneType",) else "suspicious")
                continue
            mname = modules[v]
            if key not in self.module_names.get(v, {mname}):
                alias_of = own_name.get(v)
                c_module = bool(self.mem.ptr(v + self.o.get("module_object", "md_def")))
                note = f" (also registered as {alias_of!r}: alias)" if alias_of else                     " (C module: its PyModuleDef name differs from the import name)" if c_module else ""
                own = None if note else self._own_package_class(key, self._type_of(v))
                if own:
                    note = f" ({own})"
                yield Finding("namespace-substitution", "2.4", v, "module", "module", key,
                              f"sys.modules[{key!r}] is module {mname!r}{note}",
                              "info" if alias_of or c_module or own else "suspicious")
        for m, mname in modules.items():
            mt = self._type_of(m)
            if m not in reg_values:
                if mt == self.t_module:
                    what, sev = "module object", "info"
                elif self.subclass_of(mt, self.t_module):
                    cm = self.class_module(mt)
                    tier = self.lib_tier(cm)
                    what = "ModuleType subclass instance" + (f" (class from {cm!r}, {tier})" if tier else "")
                    sev = "info" if tier else "suspicious"
                else:
                    what, sev = f"module-structured object claiming {self._claimed(mt)!r}", "suspicious"
                yield Finding("module-mimic", "2.3", m, self._claimed(mt), "module", mname,
                              f"{what} not registered in sys.modules", sev)
            md = self.mem.ptr(m + self.md_dict)
            b = self.dict_str_items(md, 1 << 16).get("__builtins__")
            if b is not None and b not in (builtins_dict, builtins_mod) and builtins_dict:
                yield Finding("namespace-substitution", "2.4", m, self._claimed(mt), "module", mname,
                              f"__builtins__ is {self._claimed(self._type_of(b))} at {b:#x}, "
                              f"not the interpreter's builtins")

    def _own_package_class(self, key: str, t: Optional[int]) -> Optional[str]:
        """Is ``t`` the class of an object that a library package put into ``sys.modules`` under a
        name of its own (lazy or deprecated submodules, a reactor object)? Text for the row, or None.

        ``t`` or one of its bases must be a class of a stdlib / installed module of the package that
        ``key`` belongs to, and must be found in that module's namespace: ``__module__`` alone is
        only a claim. Every function of the classes up to there must come from library files too.
        A proxy put in the place of *another* package's module does not qualify."""
        for _ in range(MAX_BASES):
            if not is_canonical_user_ptr(t) or t == self.t_module or not self.is_heap_type(t):
                return None
            tdict = self.mem.ptr(t + self.tp_dict) if self.tp_dict is not None else None
            items = self.dict_str_items(tdict, 1024) if tdict else {}
            for fn in items.values():
                if self._type_of(fn) == self.t_func and not self._from_library_file(fn):
                    return None
            cm = self._str(items.get("__module__"))
            tier = self.lib_tier(cm)
            if tier and cm.split(".")[0] == key.split(".")[0]:
                m = self._registered.get(cm)
                if m and t in self._globals_items(self.mem.ptr(m + self.md_dict)).values():
                    return f"class {self.types.name(t)!r} of {cm!r}, {tier}: the package's own object"
            t = self.mem.ptr(t + self.tp_base)
        return None

    def _from_library_file(self, fn: int) -> bool:
        """The function's ``co_filename`` is a library file and ``code_claim`` does not object."""
        self.lib_tier("sys")  # loads sys.modules / lib paths
        code = self.mem.ptr(fn + self.fn_code)
        fname = self._str(self.mem.ptr(code + self.code_file), 1024) if is_canonical_user_ptr(code) else None
        return self.lp is not None and self.lp.tier(fname) is not None and self.code_claim(fn) is None

    def _extension_child(self, key: str, v: int, vt: Optional[int], modules: Dict[int, str]) -> Optional[str]:
        """``sys.modules["X.child"]`` is an object of a static C type that the C extension module X
        holds as its attribute ``child`` (cffi registers ``X.lib`` this way). X is looked up among
        all module objects, because an extension inside another one need not be registered."""
        parent, _, child = key.rpartition(".")
        md_def = self.o.get("module_object", "md_def")
        flags = self.mem.u64(vt + self.tp_flags) if is_canonical_user_ptr(vt) else None
        if not parent or md_def is None or flags is None or flags & self.heaptype:
            return None
        for m in modules:
            names = self.module_names.get(m, set())
            if parent not in names and parent not in {n.rsplit(".", 1)[-1] for n in names}:
                continue
            if self.mem.ptr(m + md_def) and self.dict_str_items(self.mem.ptr(m + self.md_dict), 1 << 16).get(child) == v:
                return f"attribute {child!r} of the C extension module {modules[m]!r}"
        return None

    def lib_tier(self, modname: Optional[str]) -> Optional[str]:
        """'stdlib' / 'site' when ``modname`` is a registered module whose ``__file__`` lies in
        the process's library directories (see libpaths), else None."""
        if not modname:
            return None
        if self._registered is None:
            self._registered = self.dict_str_items(self.interp.modules, 1 << 16)                 if self._is(self.interp.modules, self.t_dict) else {}
            self.lp = lib_paths(self.mem, self.rt, self.interp)
        m = self._registered.get(modname)
        if m is None or self.module_structure(m) is None:
            return None
        f = self._str(self.dict_str_items(self.mem.ptr(m + self.md_dict), 1 << 16).get("__file__"), 1024)
        return self.lp.tier(f)

    def class_module(self, t: int) -> Optional[str]:
        tdict = self.mem.ptr(t + self.tp_dict) if self.tp_dict is not None else None
        return self._str(self.dict_str_items(tdict, 256).get("__module__")) if tdict else None

    # ------------------------------------------------------ code provenance --
    def _globals_items(self, g: int) -> Dict[str, int]:
        if g not in self._gitems:
            self._gitems[g] = self.dict_str_items(g, 1 << 16) if is_canonical_user_ptr(g) else {}
        return self._gitems[g]

    def _keys_resident(self, g: int) -> bool:
        """Can every key of the dict ``g`` be read, so that a missing key is really missing?"""
        n = 0
        for k, _ in self.dicts.items(g):
            if self.mem.read(k, 64) is None:
                return False
            n += 1
        used = self.mem.i64(g + self.dicts.ma_used)
        return used is not None and n >= used

    def _bundled_same_file(self, fname: str, mfile: str) -> bool:
        """A bundled runtime compiles its stdlib with relative names (``encodings\\cp1252.py``)
        while ``__file__`` is the archive path (``...\\python313.zip\\encodings\\cp1252.pyc``)."""
        if paths.is_file_path(fname) or self.lp is None or not self.lp.bundled_stdlib_module(fname):
            return False
        rel = "/" + fname.replace("\\", "/").lower()
        m = mfile.replace("\\", "/").lower()
        return m.endswith(rel) or m.endswith(rel + "c")

    def _module_for_file(self, fname: str) -> Optional[str]:
        """Dotted module name implied by a library path (``.../json/scanner.py`` -> ``json.scanner``)."""
        bundled = self.lp.bundled_stdlib_module(fname)
        if bundled:
            return bundled
        roots = [paths.norm(r) for r in tuple(self.lp.stdlib) + tuple(self.lp.site) if paths.is_file_path(r)]
        key = paths.norm(fname)  # Windows: case-folded, no drive (POSIX: unchanged)
        for r in sorted(roots, key=len, reverse=True):
            if key.startswith(r):
                rel = fname[len(fname) - (len(key) - len(r)):].replace("\\", "/")
                for ext in (".py", ".pyc"):
                    if rel.endswith(ext):
                        rel = rel[: -len(ext)]
                if rel.endswith("/__init__"):
                    rel = rel[: -len("/__init__")]
                return rel.replace("/", ".") if rel and "." not in rel else None
        return None

    def _line_span(self, code: int) -> Optional[Tuple[int, int]]:
        c = lambda n: self.o.get("code_object", n)  # noqa: E731
        first = self.mem.i32(code + c("firstlineno")) if c("firstlineno") is not None else None
        if c("co_code_adaptive") is not None:
            fmt, field = "locations", "linetable"
        elif c("lnotab") is not None:
            fmt, field = "lnotab", "lnotab"
        else:
            fmt, field = "linetable310", "linetable"
        b = self.mem.ptr(code + c(field)) if c(field) is not None else None
        if first is None or not self._is(b, self.t_bytes):
            return None
        n = self.mem.i64(b + self.o.get("bytes_object", "ob_size"))
        if n is None or not 0 <= n <= 1 << 20:
            return None
        table = self.mem.read(b + self.o.get("bytes_object", "ob_sval"), n) if n else b""
        return lines.line_span(fmt, table, first) if table is not None else None

    def line_conflicts(self, g: int) -> List[Tuple[str, Tuple[int, int], str, Tuple[int, int]]]:
        """Pairs of code objects of functions defined in the module whose namespace is ``g``
        (module level and class methods, ``co_filename`` = the module's ``__file__``) whose
        source line ranges cannot both come from one
        compilation of one file: ranges that cross, or (3.11+, where code objects carry
        ``co_qualname``) one range inside another whose code is not nested in it. Wrappers
        made by decorators share or nest their code, so they do not conflict."""
        c_qual = self.o.get("code_object", "qualname")
        codes: Dict[int, Tuple[Tuple[int, int], str, int]] = {}
        mfile = self._str(self._globals_items(g).get("__file__"), 1024)
        if not mfile:
            return []
        fnames: Dict[int, Optional[str]] = {}  # co_filename object -> text (cache)

        def add(fn: int) -> None:
            if self.mem.ptr(fn + self.fn_globals) != g:
                return
            code = self.mem.ptr(fn + self.fn_code)
            if not is_canonical_user_ptr(code) or code in codes:
                return
            fp = self.mem.ptr(code + self.code_file)
            if fp not in fnames:
                fnames[fp] = self._str(fp, 1024)
            if fnames[fp] not in (mfile, mfile[:-1] if mfile.endswith(".pyc") else None):
                return  # generated code (dataclasses, pydantic: "<string>") or code from elsewhere
            sp = self._line_span(code)
            if sp is None:
                return
            q = self._str(self.mem.ptr(code + c_qual)) if c_qual is not None else None
            q = q or self._str(self.mem.ptr(code + self.o.get("code_object", "name"))) or "?"
            if q.rsplit(".", 1)[-1] == "__annotate__":
                return  # 3.14 annotation functions span every annotated line of their scope
            codes[code] = (sp, q, code)

        for v in self._globals_items(g).values():
            t = self._type_of(v)
            if t == self.t_func:
                add(v)
            elif self.subclass_of(t, self.t_type) and self.is_heap_type(v) and self.tp_dict is not None:
                td = self.mem.ptr(v + self.tp_dict)
                for m in (self.dict_str_items(td, 512).values() if td else ()):
                    if self._type_of(m) == self.t_func:
                        add(m)
        items = sorted(codes.values())
        out = []
        for i, ((a0, a1), qa, ca) in enumerate(items):
            for (b0, b1), qb, cb in items[i + 1:]:
                if b0 > a1:
                    break
                inside = b1 <= a1  # b0 >= a0 by sort order
                if inside and (c_qual is None or qb.startswith(qa + ".<locals>.")
                               or ((a0, a1) == (b0, b1) and qa.startswith(qb + ".<locals>."))):
                    continue
                if inside and (self._contains_code(ca, cb) or ((a0, a1) == (b0, b1) and self._contains_code(cb, ca))):
                    continue  # "global X; class X:" inside a function: nested, but the qualname does not say so
                out.append((qa, (a0, a1), qb, (b0, b1)))
        return out

    def _contains_code(self, outer: int, inner: int) -> bool:
        """Is the code object ``inner`` a constant of ``outer``, or of code nested in it? The
        compiler puts nested code there, so both then come from one compilation."""
        off, todo, seen = self.o.get("code_object", "consts"), [outer], set()
        while off is not None and todo and len(seen) < MAX_NESTED_CODE:
            c = todo.pop()
            if c in seen:
                continue
            seen.add(c)
            nested = [x for x in self._tuple_items(self.mem.ptr(c + off)) if self._type_of(x) == self.t_code]
            if inner in nested:
                return True
            todo += nested
        return False

    def _tuple_items(self, tup: Optional[int]) -> List[int]:
        if not is_canonical_user_ptr(tup) or self._type_of(tup) != self.types.sym("PyTuple_Type"):
            return []
        n = self.mem.i64(tup + self.o.get("tuple_object", "ob_size"))
        if n is None or not 0 < n <= 1 << 16:
            return []
        raw = self.mem.read(tup + self.o.get("tuple_object", "ob_item"), 8 * n) or b""
        return [p for (p,) in struct.iter_unpack("<Q", raw) if is_canonical_user_ptr(p)]

    def code_claim(self, fn: int) -> Optional[str]:
        """Why the library file named by ``fn``'s ``co_filename`` is not where ``fn`` comes
        from, or None. Filenames are attacker-controlled (``compile(src, stdlib_path)``);
        a library function lives in that module's namespace (or in globals named after
        that module, or ``__main__`` for ``python -m``).

        Globals that carry the right ``__name__`` but belong to no module are believed only
        if the import system made them: it leaves a ``ModuleSpec`` in ``__spec__``, also when
        the module was removed from ``sys.modules`` later. ``exec(code, {"__name__": ...})``
        does not. (An attacker can plant a spec too; this raises the bar, it is no proof.)"""
        if fn not in self._claims:
            self._claims[fn] = self._code_claim(fn)
        return self._claims[fn]

    def module_by_globals(self, g: Optional[int]) -> Optional[Tuple[str, int]]:
        """(name, module) of the ``sys.modules`` entry whose namespace is the dict ``g``."""
        self.lib_tier("sys")  # loads sys.modules / lib paths
        if self._mod_by_dict is None:
            self._mod_by_dict = {}
            for name, m in (self._registered or {}).items():
                if self.module_structure(m) is not None:
                    self._mod_by_dict.setdefault(self.mem.ptr(m + self.md_dict), (name, m))
        return self._mod_by_dict.get(g or 0)

    def imported_namespace(self, g: int) -> bool:
        """Does the globals dict ``g`` carry a ``ModuleSpec``, i.e. was it filled by an import?"""
        spec = self._globals_items(g).get("__spec__")
        return is_canonical_user_ptr(spec) and self.types.name(self._type_of(spec)) == "ModuleSpec"

    def _code_claim(self, fn: int) -> Optional[str]:
        self.lib_tier("sys")  # loads sys.modules / lib paths
        code = self.mem.ptr(fn + self.fn_code)
        if not is_canonical_user_ptr(code) or self.code_file is None:
            return None
        fptr = self.mem.ptr(code + self.code_file)
        fname = self._str(fptr, 1024)
        frozen = bool(fname) and fname.startswith("<frozen ") and fname.endswith(">")
        if not fname or (fname.startswith("<") and not frozen) or self.lp is None or self.lp.tier(fname) is None:
            return None
        g = self.mem.ptr(fn + self.fn_globals)
        gi = self._globals_items(g)
        hit = self.module_by_globals(g)
        if hit is None:
            if not gi or self.imported_namespace(g):  # not resident / imported, then dropped from sys.modules
                return None
            expected = fname[len("<frozen "):-1] if frozen else self._module_for_file(fname)
            gname = self._str(gi.get("__name__"))
            what = "frozen module" if frozen else "library file"
            if gname in (None, "__main__"):
                # exec(code, {}) and exec(code, {"__name__": "__main__"}). ``python -m`` runs in the
                # registered __main__ module and runpy leaves a ModuleSpec: both were handled above.
                if not frozen and not fname.endswith((".py", ".pyc")):  # templates shipped in a package
                    return None
                if gname is None and not self._keys_resident(g):  # the name may be paged out
                    return None
            elif expected and gname.startswith(expected + "."):
                return None
            if expected and gname == expected:
                if not frozen and not fname.endswith((".py", ".pyc")):  # templates shipped in a package
                    return None
                return (f"co_filename {fname!r} is a {what}, but its globals belong to no module and have no "
                        f"ModuleSpec: they were not made by importing {gname!r}")
            return (f"co_filename {fname!r} is a {what}, but its globals are no module's namespace "
                    f"(globals.__name__={gname!r})")
        if frozen:
            return None
        mname = hit[0]
        mfile = self._str(gi.get("__file__"), 1024)
        if mfile and mfile != fname and mfile != fname + "c" and not self._bundled_same_file(fname, mfile):
            return f"co_filename {fname!r}, but it lives in module {mname!r} (__file__={mfile!r})"
        return None

    def _stdlib_namespace_class(self, v: int, registered: Dict[str, int]) -> Optional[str]:
        """Name of the stdlib module that defines and exports class ``v`` (a pseudo-module
        such as ``typing.io``), or None. "stdlib" = ``__file__`` under the interpreter's
        own ``lib/pythonX.Y/``."""
        if not (self.subclass_of(self._type_of(v), self.t_type) and self.is_heap_type(v)):
            return None
        tdict = self.mem.ptr(v + self.tp_dict) if self.tp_dict is not None else None
        owner = self._str(self.dict_str_items(tdict, 256).get("__module__")) if tdict else None
        m = registered.get(owner or "")
        if m is None or self.module_structure(m) is None:
            return None
        md = self.dict_str_items(self.mem.ptr(m + self.md_dict), 1 << 16)
        f = self._str(md.get("__file__")) or ""
        ver = self.rt.version
        if self.rt.platform == "windows":  # <prefix>\Lib\json\__init__.py
            key = paths.norm(f)
            in_lib = "\\lib\\" in key and "-packages\\" not in key
        else:
            lib = f"/lib/python{ver.major}.{ver.minor}/" if ver else None
            in_lib = bool(lib) and lib in f and "-packages/" not in f
        if in_lib and v in md.values():
            return owner
        return None

    def _library_owned(self, functions: List[int], module_dicts: Dict[int, int], heap_types: Set[int],
                       modules: Dict[int, str]) -> Dict[int, str]:
        """Functions owned by library code: stored in the namespace of a stdlib / installed
        package module or class, or compiled from a file in those directories (templates).
        Returns {function: owner description}."""
        fset = set(functions)
        owned: Dict[int, str] = {}
        self.lib_tier("sys")  # loads sys.modules / lib paths
        for d, m in module_dicts.items():
            mname = modules.get(m)
            tier = self.lib_tier(mname)
            if tier:
                for k, v in self.dict_str_items(d, 1 << 16).items():
                    if v in fset:
                        owned.setdefault(v, f"module {mname!r} ({tier})")
        for t in heap_types:
            if not self.is_heap_type(t):
                continue
            tdict = self.mem.ptr(t + self.tp_dict)
            items = self.dict_str_items(tdict, 1024) if tdict else {}
            cm = self._str(items.get("__module__"))
            tier = self.lib_tier(cm)
            if tier:
                for v in items.values():
                    if v in fset:
                        owned.setdefault(v, f"class {cm}.{self.types.name(t)} ({tier})")
        for fn in functions:
            code = self.mem.ptr(fn + self.fn_code)
            fname = self._str(self.mem.ptr(code + self.code_file), 1024) if is_canonical_user_ptr(code) else None
            tier = self.lp.tier(fname) if self.lp is not None else None
            if tier and fn not in owned and self.code_claim(fn) is None:
                owned[fn] = f"compiled from {tier} file {fname!r}"
        return owned

    def _dict_only(self, functions: List[int], module_dicts: Dict[int, int], heap_types: Set[int],
                   modules: Dict[int, str]) -> Iterator[Finding]:
        cands = [fn for fn in functions
                 if is_canonical_user_ptr(self.mem.ptr(fn + self.fn_globals))
                 and self.mem.ptr(fn + self.fn_globals) not in module_dicts]
        if not cands:
            return
        owned = self._library_owned(cands, module_dicts, heap_types, modules)
        # functions sharing globals with an owned one (e.g. its 3.14 __annotate__) share the owner
        by_globals = {self.mem.ptr(fn + self.fn_globals): o for fn, o in owned.items()}
        groups: Dict[tuple, Tuple[Finding, List[int], Set[int]]] = {}  # same code -> (row, copies, globals)
        for fn in cands:
            g = self.mem.ptr(fn + self.fn_globals)
            name = self.function_structure(fn) or "?"
            gi = self.dict_str_items(g, 64)
            gname = self._str(gi.get("__name__")) if "__name__" in gi else None
            code = self.mem.ptr(fn + self.fn_code)
            fname = self._str(self.mem.ptr(code + self.code_file), 512) if code else None
            fmod = self._str(self.mem.ptr(fn + self.fn_module)) if self.fn_module is not None else None
            tier = self.lib_tier(fmod)
            owner = owned.get(fn) or by_globals.get(g)
            benign = gname is not None and gname.startswith("namedtuple_")
            keys = sorted(gi)[:8]
            claim = None if benign else self.code_claim(fn)
            note = " (collections.namedtuple)" if benign else                 f" (code generated for {fmod!r}, {'stdlib' if tier == 'stdlib' else 'installed third-party package'})"                 if tier else f" (owned by {owner})" if owner else ""
            row = Finding("dict-only-execution", "1.12", fn, self._claimed(self._type_of(fn)), "function", name,
                          f"__globals__ {g:#x} is no module's namespace; file={fname!r} "
                          f"globals.__name__={gname!r} __module__={fmod!r} keys={keys}" + note
                          + (f"; {claim}" if claim else ""),
                          "suspicious" if claim else "info" if benign or tier or owner else "suspicious")
            line = self.mem.i32(code + self.co_firstlineno) if code and self.co_firstlineno is not None else None
            key = (row.claimed, name, fname, line, gname, fmod, row.severity, note, bool(claim))
            _, fns, spaces = groups.setdefault(key, (row, [], set()))
            fns.append(fn)
            spaces.add(g)
        for row, fns, spaces in groups.values():
            if len(fns) > 1:
                row.detail += (f"; {len(fns)} functions with this code in {len(spaces)} namespace(s), also "
                               + " ".join(f"{a:#x}" for a in fns[1:MAX_COPIES + 1])
                               + (" …" if len(fns) > MAX_COPIES + 1 else ""))
            yield row

    def _string_defined(self, functions: List[int], module_dicts: Dict[int, int],
                        modules: Dict[int, str]) -> Iterator[Finding]:
        """Module-level functions of a non-library module whose code was compiled from a
        string (``exec(decoded_source)`` in a script's namespace, as in W4SP stage 2).
        Code generators (dataclasses, namedtuple, attrs) rename their functions
        (``Cls.__init__``) or use their own globals, and library modules are skipped."""
        for fn in functions:
            g = self.mem.ptr(fn + self.fn_globals)
            m = module_dicts.get(g)
            code = self.mem.ptr(fn + self.fn_code)
            if m is None or not is_canonical_user_ptr(code):
                continue
            fname = self._str(self.mem.ptr(code + self.code_file), 512) or ""
            if not fname.startswith("<") or fname.startswith(("<frozen", "<module>")):
                continue
            qual = self._str(self.mem.ptr(fn + self.fn_qualname)) or ""
            if "." in qual:
                continue
            mname = modules.get(m)
            gd = self.dict_str_items(g, 1 << 12)
            mfile = self._str(gd.get("__file__"), 1024)
            tier = self.lib_tier(mname)
            if tier is None:
                yield Finding("string-defined-function", "-", fn, self._claimed(self._type_of(fn)), "function",
                              qual, f"defined at module level of {mname!r} (__file__={mfile!r}) by code compiled "
                              f"from a string (co_filename={fname!r}): exec() of generated or decoded source")
            elif gd.get(qual) != fn and not qual.startswith("<"):
                # exec() with a library module's globals and separate locals - e.g. a .pth line
                # run by site.addpackage(): the function is not part of that module's namespace
                yield Finding("string-defined-function", "-", fn, self._claimed(self._type_of(fn)), "function",
                              qual, f"compiled from a string (co_filename={fname!r}) with the globals of {tier} "
                              f"module {mname!r} but not defined in it: exec() of code inside that module "
                              f"(e.g. a .pth line executed by site)")

    def _foreign_code(self, functions: List[int], module_dicts: Dict[int, int]) -> Iterator[Finding]:
        """Functions in a module's namespace whose library-looking ``co_filename`` is not
        backed by that module (see ``code_claim``), and library modules holding functions
        whose line ranges conflict (``line_conflicts``). Dict-only functions are reported
        by the 1.12 check instead."""
        for fn in functions:
            if self.mem.ptr(fn + self.fn_globals) not in module_dicts:
                continue
            claim = self.code_claim(fn)
            if claim:
                name = self._str(self.mem.ptr(fn + self.fn_qualname)) or self.function_structure(fn) or "?"
                yield Finding("code-provenance", "-", fn, self._claimed(self._type_of(fn)), "function", name, claim)
        for name, m in sorted((self._registered or {}).items()):
            if self.lib_tier(name) is None or self.module_structure(m) is None:
                continue
            g = self.mem.ptr(m + self.md_dict)
            mfile = self._str(self._globals_items(g).get("__file__"), 1024)
            for qa, (a0, a1), qb, (b0, b1) in self.line_conflicts(g):
                yield Finding("code-provenance", "-", m, self._claimed(self._type_of(m)), "module", name,
                              f"{qa} (lines {a0}-{a1}) and {qb} (lines {b0}-{b1}) of {mfile!r} overlap without "
                              f"nesting: one of them was compiled from other source under this file name "
                              f"and exec'd with the module's globals")

    def _resurrected(self, objs: List[GCObject]) -> Iterator[Finding]:
        for g in objs:
            t = self._type_of(g.address)
            fin = self.mem.ptr(t + self.tp_finalize) if is_canonical_user_ptr(t) else None
            yield Finding("finalizer-resurrection", "1.15", g.address, self._claimed(t), "gc object",
                          self._claimed(t),
                          f"FINALIZED bit set but object is alive on {g.generation}; "
                          f"tp_finalize={'set' if fin else 'NULL'}")
