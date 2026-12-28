"""Hook / interposition points of a CPython interpreter, read straight from memory.

Every place where code can be interposed on the interpreter is enumerated and
compared with the interpreter's *default* state; only deviations are reported.

=================  ==========================================================
check              what is read / what the default is
=================  ==========================================================
trace-profile      ``PyThreadState.c_tracefunc/c_traceobj`` and
                   ``c_profilefunc/c_profileobj`` per thread (``sys.settrace``,
                   ``sys.setprofile`` or C ``PyEval_SetTrace``); default NULL.
                   Also ``threading._trace_hook/_profile_hook`` (applied to
                   every new thread); default None.
monitoring         ``interp->monitoring_callables[tool][event]`` (3.12+
                   ``sys.monitoring``); default empty. The legacy
                   settrace/setprofile backends (tools 6/7, C callables in the
                   interpreter image) are left to trace-profile.
audit-hook         Python hooks in ``interp->audit_hooks`` and C hooks on the
                   ``_PyRuntime`` audit hook chain; default none. A hook list
                   that exists but is *empty* means hooks were registered and
                   then removed - the API offers no way to remove one.
eval-frame         ``interp->eval_frame`` (PEP 523); default NULL (3.11+) or
                   ``_PyEval_EvalFrameDefault`` (<=3.10).
import-hook        ``sys.meta_path`` / ``sys.path_hooks`` entries other than
                   importlib's own finders, which are recognised by identity (the
                   class objects in ``_frozen_importlib``'s namespace), not by
                   name; ``builtins.__import__`` that is not ``interp->import_func``.
builtins-hook      ``builtins`` values that are Python functions / bound
                   methods / foreign callables, or C functions stored under
                   another name.
sys-hook           ``sys.excepthook`` / ``displayhook`` / ``breakpointhook`` /
                   ``unraisablehook`` that differ from ``sys.__<name>__``;
                   ``threading.excepthook`` vs ``threading.__excepthook__``.
codec-hook         ``interp->codec_search_path`` entries other than
                   ``encodings.search_function``.
monkeypatch        a module attribute that is a Python function defined in
                   *another* namespace under another name (``os.system =
                   wrapper``); any Python function inside a C module; a method
                   of a module-level class whose code comes from no module, or
                   from another file than its name says (``Auth.verify = wrapper``).
                   A decorator defined in a normal module is not reported; at module
                   level, application code wrapped by a decorator that the module
                   itself imported is ``info``; so is a wrapper around the module's own
                   function whose maker lives in a module that the application imports
                   (``tracing.instrument(policy, ["scan"])``, see ``_instrumented``).
                   Functions of one module that were made at the same place and have
                   bytecode of the same size are one row, which names each of them.
code-swap          a function that lives in a module (or one of its classes) but
                   runs code compiled from another file (``f.__code__ =
                   g.__code__``): object, name and module stay the original ones.
instance-method    an instance attribute that hides a method of its class
                   (``obj.on_message = MethodType(f, obj)``); the class itself
                   is unchanged. Switching between methods of the class itself
                   (``self.write = self._write_fast``) is not reported.
signal-handler     the C table behind ``signal.signal()``, found by its shape
                   (``signal_table``); default ``SIG_DFL`` / ``SIG_IGN`` / not
                   ours / ``default_int_handler``.
log-filter         ``filters`` of ``logging`` loggers and handlers: they can drop
                   records before they are written.
logger-off         loggers with ``disabled`` set or an own level of CRITICAL or above, and
                   ``logging.disable()``. Always ``info``: libraries do this too; ask who
                   switched off an application's own (audit) logger, and when.
=================  ==========================================================

Severity is triage, not proof: a deviation whose callable comes from the
interpreter's own library directories (stdlib, site/dist-packages, frozen
importlib, the interpreter image or lib-dynload) is ``info``; anything else
(a script, ``<string>``, anonymous memory, an unknown module) is ``suspicious``.
A C pointer into a second mapping of a library file, away from its loaded image,
is ``suspicious`` too: that is how libffi's static trampolines place ctypes
callbacks when libffi is linked into the interpreter.
Filenames are attacker-controlled, so ``info`` rows are still listed, and a library
file name is only believed when the function lives in that module's namespace
(``Structural.code_claim``), and a class's ``__module__`` only when that module holds the
class or its methods run in that module's namespace. Audit hooks, ``builtins`` replacements and
``sys.monitoring`` tools are never installed by the standard library, so a stdlib
file name does not lower their severity. A library file name is not believed either when its
module was imported and then removed from ``sys.modules`` (``_vanished``): packages stay
registered, code that hides does not. Signal handlers and log filters are ordinary
application features: they are ``suspicious`` only if their code does not belong to the module
it runs in (``foreign``: no module's namespace, another file, a compiled string).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from . import paths
from .libpaths import lib_paths
from .heapwalk import gc_objects
from .memory import Mem, is_canonical_user_ptr
from .runtime import InterpreterInfo, Mapping, RuntimeInfo
from .structural import Structural
from .values import ValueReader

MAX_LIST = 4096
SYS_HOOKS = ("excepthook", "displayhook", "breakpointhook", "unraisablehook")
DEFAULT_FINDER_MODULES = ("_frozen_importlib", "_frozen_importlib_external",
                          "importlib._bootstrap", "importlib._bootstrap_external")
SITEBUILTINS = ("_sitebuiltins",)
# hooks that no standard-library module installs (Python-level callables)
STDLIB_NEVER = ("audit-hook", "builtins-hook", "monitoring")
# sys.monitoring tool ids used by CPython itself for sys.setprofile / sys.settrace (3.12+)
LEGACY_TOOL_IDS = (6, 7)
# Mappings of one ELF file closer than this belong to the same loaded image (segment gaps)
IMAGE_GAP = 2 << 20
MAX_CODE_NESTING = 6
MAX_SHOWN = 8  # further instances named in one instance-method row
# signal numbers (Linux x86-64 / Windows) for display
SIGNALS = {
    "linux": dict(enumerate(
        "HUP INT QUIT ILL TRAP ABRT BUS FPE KILL USR1 SEGV USR2 PIPE ALRM TERM STKFLT CHLD CONT STOP TSTP TTIN TTOU "
        "URG XCPU XFSZ VTALRM PROF WINCH IO PWR SYS".split(), 1)),
    "windows": {2: "INT", 4: "ILL", 8: "FPE", 11: "SEGV", 15: "TERM", 21: "BREAK", 22: "ABRT"},
}
LOG_LEVELS = {10: "DEBUG", 20: "INFO", 30: "WARNING", 40: "ERROR", 50: "CRITICAL"}  # logging/__init__.py
LOG_CRITICAL = 50
NSIG = {"linux": 65, "windows": 23}  # <signal.h>: size of the handler table


@dataclass
class HookFinding:
    check: str
    mechanism: str  # e.g. sys.settrace, builtins.open
    target: str  # where it is installed (thread, tool/event, list index ...)
    address: int  # the hook object (or C function pointer)
    hook: str  # description of the callable
    origin: str  # file / mapping it comes from
    severity: str  # suspicious | info
    detail: str = ""


@dataclass
class Callable:
    kind: str  # function | method | partial | cfunction | class | instance | cpointer | ?
    name: str
    origin: Optional[str]  # filename / module file / mapping path
    lib: bool  # origin is part of the interpreter installation


class Hooks:
    def __init__(self, mem: Mem, rt: RuntimeInfo, interp: InterpreterInfo, mappings: Sequence[Mapping] = ()):
        self.mem, self.rt, self.interp = mem, rt, interp
        self.s = Structural(mem, rt, interp)
        self.o = rt.offsets
        self.h = lambda n: self.o.get("hooks", n)  # noqa: E731
        self.mappings = sorted(mappings, key=lambda m: m.start)
        self._images: Optional[Dict[str, Tuple[int, int]]] = None
        self.claims: Dict[int, str] = {}  # hook object -> why its claimed library origin is not believed
        sym = self.s.types.sym
        self.t_list, self.t_method, self.t_cfunc = sym("PyList_Type"), sym("PyMethod_Type"), sym("PyCFunction_Type")
        self.t_none = sym("_Py_NoneStruct")
        self.eval_default = sym("_PyEval_EvalFrameDefault")
        self.co_name = self.o.get("code_object", "name")
        self.co_firstlineno = self.o.get("code_object", "firstlineno")
        self.lst_size, self.lst_item = self.o.get("list_object", "ob_size"), self.o.get("list_object", "ob_item")
        self.tp_name = self.o.get("type_object", "tp_name")
        self.lp = lib_paths(mem, rt, interp)
        self.lib_prefixes = self.lp.stdlib + self.lp.site
        self._modules: Optional[Dict[str, int]] = None
        self._mod_dicts: Dict[int, Dict[str, int]] = {}
        self.v = ValueReader(mem, rt, self.s.types)
        self.co_consts = self.o.get("code_object", "consts")
        self._instances: Optional[Dict[int, List[int]]] = None
        self._class_fns: Dict[int, Dict[str, int]] = {}

    # ------------------------------------------------------------ helpers --
    def _dict(self, d: Optional[int]) -> Dict[str, int]:
        if not is_canonical_user_ptr(d):
            return {}
        if d not in self._mod_dicts:
            self._mod_dicts[d] = self.s.dict_str_items(d)
        return self._mod_dicts[d]

    def modules(self) -> Dict[str, int]:
        if self._modules is None:
            self._modules = self._dict(self.interp.modules)
        return self._modules

    def module_dict(self, name: str) -> Dict[str, int]:
        m = self.modules().get(name)
        if m is None or not self.s.module_structure(m):
            return {}
        return self._dict(self.mem.ptr(m + self.s.md_dict))

    def list_items(self, lst: Optional[int]) -> Optional[List[int]]:
        if not self.s._is(lst, self.t_list):
            return None
        n = self.mem.i64(lst + self.lst_size)
        items = self.mem.ptr(lst + self.lst_item)
        if n is None or not 0 <= n <= MAX_LIST:
            return None
        if n == 0:
            return []
        raw = self.mem.read(items, 8 * n) if is_canonical_user_ptr(items) else None
        if raw is None:
            return None
        return [int.from_bytes(raw[i * 8 : i * 8 + 8], "little") for i in range(n)]

    def mapping_of(self, addr: Optional[int]) -> Optional[Mapping]:
        for m in self.mappings:
            if m.start <= (addr or 0) < m.end:
                return m
        return None

    def _lib_path(self, path: Optional[str]) -> bool:
        if not path:
            return False
        if paths.under(path, self.lib_prefixes) or (self.rt.image and path == self.rt.image):
            return True
        if self.lp.bundled_stdlib_module(path):  # bundled runtime: stdlib by name (see libpaths)
            return True
        # libffi is deliberately not "library": a hook pointer there is a ctypes callback
        # trampoline (libffi >= 3.4 static trampolines), i.e. Python code posing as C.
        return paths.basename(path).startswith("libpython")

    def cpointer(self, addr: int) -> Callable:
        m = self.mapping_of(addr)
        if m is None:
            return Callable("cpointer", f"{addr:#x}", "unmapped", False)
        if not m.path or m.path == "Anonymous Mapping":
            return Callable("cpointer", f"anon+{addr - m.start:#x}", "anonymous memory", False)
        name = f"{paths.basename(m.path)}+{addr - m.start:#x}"
        if self._lib_path(m.path) and not self._in_load_image(m):
            # A second mapping of the file away from where the loader put it. libffi's static
            # trampolines do this: when libffi is linked into the interpreter (python-build-standalone),
            # a ctypes callback's code address is a remapped page of the interpreter executable.
            return Callable("cpointer", f"{name} (extra mapping)",
                            f"{m.path}, mapped again outside its loaded image (libffi trampoline)", False)
        return Callable("cpointer", name, m.path, self._lib_path(m.path))

    def _in_load_image(self, m: Mapping) -> bool:
        """Is ``m`` part of the largest run of adjacent mappings of its file (the loaded ELF image)?"""
        if self._images is None:
            self._images = {}
            by_path: Dict[str, List[Mapping]] = {}
            for x in self.mappings:
                if paths.is_file_path(x.path):
                    by_path.setdefault(x.path, []).append(x)
            for path, ms in by_path.items():
                ms.sort(key=lambda x: x.start)
                runs: List[List[Mapping]] = [[ms[0]]]
                for x in ms[1:]:
                    if x.start - runs[-1][-1].end <= IMAGE_GAP:
                        runs[-1].append(x)
                    else:
                        runs.append([x])
                best = max(runs, key=lambda r: r[-1].end - r[0].start)
                self._images[path] = (best[0].start, best[-1].end)
        lo, hi = self._images.get(m.path or "", (m.start, m.end))
        return lo <= m.start < hi

    def _class_module(self, t: int) -> Optional[str]:
        d = self.mem.ptr(t + self.s.tp_dict) if self.s.tp_dict is not None else None
        return self.s._str(self._dict(d).get("__module__")) if d else None

    def _module_file(self, modname: Optional[str]) -> Optional[str]:
        if not modname:
            return None
        if modname.startswith(DEFAULT_FINDER_MODULES[:2]):
            return f"<frozen {modname}>"
        return self.s._str(self.module_dict(modname).get("__file__"))

    def describe(self, obj: int, depth: int = 0) -> Callable:
        t = self.s._type_of(obj)
        if t is None:
            return Callable("?", f"{obj:#x}", None, False)
        if t == self.s.t_func:
            code = self.mem.ptr(obj + self.s.fn_code)
            qual = self.s._str(self.mem.ptr(obj + self.s.fn_qualname)) or self.s._str(self.mem.ptr(obj + self.s.fn_name))
            fn = self.s._str(self.mem.ptr(code + self.s.code_file)) if is_canonical_user_ptr(code) else None
            line = self.mem.i32(code + self.co_firstlineno) if is_canonical_user_ptr(code) else None
            lib = self._lib_path(fn)
            if lib:
                claim = self.s.code_claim(obj) or self._vanished(obj)
                if claim:
                    self.claims[obj] = claim
                    lib = False
            return Callable("function", qual or "?", f"{fn}:{line}" if fn else None, lib)
        if t == self.t_method and depth < 3:
            inner = self.describe(self.mem.ptr(obj + self.h("method_im_func")) or 0, depth + 1)
            return Callable("method", inner.name, inner.origin, inner.lib)
        if t == self.t_cfunc or (self.s.types.name(t) == "builtin_function_or_method"):
            ml = self.mem.ptr(obj + self.h("cfunc_m_ml"))
            name = self.mem.cstring(self.mem.ptr(ml + self.h("methoddef_ml_name")) or 0, 128) if ml else None
            meth = self.mem.ptr(ml + self.h("methoddef_ml_meth")) if ml else None
            mod = self.s._str(self.mem.ptr(obj + self.h("cfunc_m_module")))
            c = self.cpointer(meth) if meth else Callable("cpointer", "?", None, False)
            nm = (name or b"?").decode("latin-1")
            return Callable("cfunction", f"{mod}.{nm}" if mod else nm, c.origin, c.lib)
        target = self._partial_target(obj, t) if depth < 3 else None
        if target:
            inner = self.describe(target, depth + 1)
            return Callable("partial", inner.name, inner.origin, inner.lib)
        if self.s.subclass_of(t, self.s.t_type):  # obj is a class (its metatype derives from type)
            return self._class_callable(obj, "class", obj)
        return self._class_callable(t, "instance", obj)

    def _vanished(self, fn: int) -> Optional[str]:
        """Why library function ``fn`` belongs to a module that hides: the module was imported (its
        globals carry a ``ModuleSpec``) and ``sys.modules`` has no entry of its name any more.
        Nothing is said when the entry is another object (a package that replaces itself, a
        reload) or when ``sys.modules`` could not be read completely."""
        g = self.mem.ptr(fn + self.s.fn_globals)
        if self.s.module_by_globals(g) or not self.s.imported_namespace(g):
            return None
        name = self.s._str(self._dict(g).get("__name__"))
        if not name or name in self.modules() or not self._modules_complete():
            return None
        return f"module {name!r} was imported and then removed from sys.modules, but its code is still in use"

    def _modules_complete(self) -> bool:
        """Were all entries of ``sys.modules`` read (no name paged out)?"""
        used = self.mem.i64((self.interp.modules or 0) + self.v.dicts.ma_used)
        return bool(self.modules()) and len(self.modules()) == used

    def _class_claim(self, cls: int, mod: Optional[str]) -> Optional[str]:
        """Why class ``cls`` does not come from the module its ``__module__`` names, or None.
        ``__module__`` is an ordinary, writable class attribute."""
        m = self.modules().get(mod or "")
        md = self.mem.ptr(m + self.s.md_dict) if m and self.s.module_structure(m) else None
        if not md or cls in self._dict(md).values():
            return None
        fns = [v for v in self._dict(self.mem.ptr(cls + self.s.tp_dict)).values() if self.s._type_of(v) == self.s.t_func]
        if not fns or any(self.mem.ptr(v + self.s.fn_globals) == md for v in fns):
            return None  # no evidence / a class made by one of the module's functions
        return f"the class says __module__={mod!r}, but {mod!r} does not hold it and its methods run in another namespace"

    def _class_callable(self, cls: int, kind: str, obj: int) -> Callable:
        name = self.s.types.name(cls) or "?"
        if not self.s.is_heap_type(cls):
            c = self.cpointer(cls)
            return Callable(kind, name, c.origin, c.lib)
        mod = self._class_module(cls)
        f = self._module_file(mod)
        if f is None and mod:
            f = (f"<module {mod!r} without __file__>" if mod in self.modules()
                 else f"<module {mod!r} not in sys.modules>")
        lib = self._lib_path(f)
        claim = self._class_claim(cls, mod) if lib else None
        if claim:
            self.claims[obj] = claim
        return Callable(kind, f"{mod}.{name}" if mod else name, f, lib and not claim)

    def _default_finders(self) -> List[int]:
        """The finder classes importlib itself defines (``BuiltinImporter``, ``PathFinder`` ...)."""
        return [v for n in DEFAULT_FINDER_MODULES[:2] for v in self.module_dict(n).values()
                if self.s.subclass_of(self.s._type_of(v), self.s.t_type)]

    def _finding(self, check, mechanism, target, obj, detail="", c: Optional[Callable] = None) -> HookFinding:
        c = c or self.describe(obj)
        if c.lib and self.lp.tier((c.origin or "").rsplit(":", 1)[0]) == "site":
            detail = "; ".join(x for x in (detail, "installed third-party package") if x)
        lib = c.lib
        if lib and check in STDLIB_NEVER and c.kind in ("function", "method", "instance", "class")                 and self.lp.tier((c.origin or "").rsplit(":", 1)[0]) == "stdlib":
            # the standard library never installs these; a stdlib file name here is a disguise
            lib = False
            detail = "; ".join(x for x in (detail, f"the standard library does not install a {check}; "
                                           "its file name is not evidence of origin") if x)
        inner = obj if obj in self.claims else (
            self.mem.ptr(obj + self.h("method_im_func")) if c.kind == "method" else None)
        if inner in self.claims and self.claims[inner] not in detail:
            detail = "; ".join(x for x in (detail, self.claims[inner]) if x)
        return HookFinding(check, mechanism, target, obj, f"{c.kind} {c.name}", c.origin or "?",
                           "info" if lib else "suspicious", detail)

    # ------------------------------------------------------------- checks --
    def analyse(self) -> List[HookFinding]:
        out: List[HookFinding] = []
        for fn in (self._trace_profile, self._monitoring, self._audit, self._eval_frame, self._import_hooks,
                   self._builtins, self._sys_hooks, self._codecs, self._monkeypatch, self._code_swap,
                   self._instance_methods, self._signals, self._log_filters, self._log_off):
            try:
                seen = {f.address for f in out}
                # monkeypatch is the catch-all: skip hooks a specific check already reported
                rows = (f for f in fn() if fn != self._monkeypatch or f.address not in seen)
                out.extend(self._one_row_per_maker(rows) if fn == self._monkeypatch else rows)
            except Exception as e:  # noqa: BLE001 - one broken check must not hide the others
                out.append(HookFinding("error", fn.__name__.strip("_"), "", 0, "", "", "info", repr(e)[:200]))
        return out

    def _code_size(self, fn: int) -> Optional[int]:
        """Size of a function's bytecode (code units from 3.11, bytes before)."""
        off = lambda n: self.o.get("code_object", n)  # noqa: E731
        code = self.mem.ptr(fn + self.s.fn_code)
        if not is_canonical_user_ptr(code):
            return None
        if off("co_code_adaptive") is not None:
            return self.mem.i64(code + off("ob_size"))
        b = self.mem.ptr(code + off("co_code")) if off("co_code") is not None else None
        return self.mem.i64(b + self.o.get("bytes_object", "ob_size")) if is_canonical_user_ptr(b) else None

    def _one_row_per_maker(self, rows: Iterable[HookFinding]) -> List[HookFinding]:
        """A library that generates 30 functions with one ``exec`` template is one fact, not 30.
        Rows of the same module (or class) are joined when origin (file and line), reason,
        severity and bytecode size are equal. The joined row names every function with its
        address; one that differs in any of these keeps a row of its own."""
        groups: Dict[tuple, List[HookFinding]] = {}
        for f in rows:
            size = self._code_size(f.address) if f.hook.startswith("function ") else None
            owner = f.mechanism.rpartition(".")[0]
            key = (owner, f.target, f.origin, f.severity, f.detail, size) if size is not None else (id(f),)
            groups.setdefault(key, []).append(f)
        out = []
        for same in groups.values():
            first = same[0]
            if len(same) > 1:
                first.detail += (f"; {len(same)} functions from this place with bytecode of the same size, also "
                                 + " ".join(f"{f.mechanism.rpartition('.')[2]}@{f.address:#x}" for f in same[1:]))
            out.append(first)
        return out

    def _trace_profile(self) -> Iterator[HookFinding]:
        for th in self.interp.threads:
            tid = th.native_thread_id if th.native_thread_id is not None else th.thread_id
            for kind, fslot, oslot in (("settrace", "tstate_c_tracefunc", "tstate_c_traceobj"),
                                       ("setprofile", "tstate_c_profilefunc", "tstate_c_profileobj")):
                func, obj = self.mem.ptr(th.address + self.h(fslot)), self.mem.ptr(th.address + self.h(oslot))
                if not func and not obj:
                    continue
                target = f"thread {tid}"
                if is_canonical_user_ptr(obj):
                    tramp = self.cpointer(func) if func else None
                    yield self._finding("trace-profile", f"sys.{kind}", target, obj,
                                        f"c_func={tramp.name if tramp else 'NULL'}")
                elif func:  # C-level PyEval_SetTrace / SetProfile without a Python object
                    c = self.cpointer(func)
                    yield self._finding("trace-profile", f"PyEval_{'SetTrace' if kind == 'settrace' else 'SetProfile'}",
                                        target, func, "C trace function, no Python callable", c)
        th = self.module_dict("threading")
        for k in ("_trace_hook", "_profile_hook"):
            v = th.get(k)
            if is_canonical_user_ptr(v) and v != self.t_none and self.s.types.name(self.s._type_of(v)) != "NoneType":
                yield self._finding("trace-profile", f"threading.{k}", "new threads", v)

    def _monitoring(self) -> Iterator[HookFinding]:
        base = self.h("interp_monitoring_callables")
        if base is None:
            return
        ntools, nev = self.h("monitoring_tool_ids"), self.h("monitoring_events")
        evnames = {v: k for k, v in (self.o.fields.get("monitoring_event_ids") or {}).items()}
        raw = self.mem.read(self.interp.address + base, 8 * ntools * nev)
        names_off = self.h("interp_monitoring_tool_names")
        if raw is None:
            return
        for tool in range(ntools):
            tname = self.s._str(self.mem.ptr(self.interp.address + names_off + 8 * tool))
            for ev in range(nev):
                cb = int.from_bytes(raw[(tool * nev + ev) * 8 : (tool * nev + ev) * 8 + 8], "little")
                if not is_canonical_user_ptr(cb):
                    continue
                c = self.describe(cb)
                if tool in LEGACY_TOOL_IDS and c.lib:
                    continue  # CPython's own sys.settrace/setprofile backend (legacy_event_handler)
                yield self._finding("monitoring", "sys.monitoring",
                                    f"tool {tool} ({tname or '-'}) event {evnames.get(ev, ev)}", cb, c=c)

    def _audit(self) -> Iterator[HookFinding]:
        lst = self.mem.ptr(self.interp.address + self.h("interp_audit_hooks"))
        if is_canonical_user_ptr(lst):
            items = self.list_items(lst)
            if items is None:
                yield HookFinding("audit-hook", "sys.addaudithook", "interp->audit_hooks", lst, "not a list", "?",
                                  "suspicious", "audit hook slot does not hold a list object")
            elif not items:
                yield HookFinding("audit-hook", "sys.addaudithook", "interp->audit_hooks", lst, "(empty list)", "-",
                                  "suspicious", "audit hooks were registered and later removed "
                                  "(sys.addaudithook offers no removal)")
            for i, h in enumerate(items or []):
                yield self._finding("audit-hook", "sys.addaudithook", f"audit_hooks[{i}]", h)
        head_off = self.h("runtime_audit_hook_head")
        if self.rt.address is None or head_off is None:
            return
        e, seen = self.mem.ptr(self.rt.address + head_off), set()
        while is_canonical_user_ptr(e) and e not in seen and len(seen) < 256:
            seen.add(e)
            fn = self.mem.ptr(e + self.h("audit_entry_func"))
            ud = self.mem.ptr(e + self.h("audit_entry_userdata"))
            c = self.cpointer(fn or 0)
            yield self._finding("audit-hook", "PySys_AddAuditHook", f"runtime chain #{len(seen) - 1}", fn or 0,
                                f"userData={ud or 0:#x}", c)
            e = self.mem.ptr(e + self.h("audit_entry_next"))

    def _eval_frame(self) -> Iterator[HookFinding]:
        off = self.h("interp_eval_frame")
        fn = self.mem.ptr(self.interp.address + off) if off is not None else None
        if not fn or fn == self.eval_default:
            return
        if self.eval_default is None and self.rt.image:
            m = self.mapping_of(fn)
            if m is not None and m.path == self.rt.image:  # the symbol is not in memory; the function is CPython's own
                return
        yield self._finding("eval-frame", "PEP 523 eval_frame", "interp->eval_frame", fn,
                            "frame evaluation replaced", self.cpointer(fn))

    def _import_hooks(self) -> Iterator[HookFinding]:
        sysd = self._dict(self.interp.sysdict)
        default = self._default_finders()
        for i, e in enumerate(self.list_items(sysd.get("meta_path")) or []):
            c = self.describe(e)
            cls = e if c.kind == "class" else self.s._type_of(e)
            if e in default:
                continue
            detail = ""
            if self._class_module(cls or 0) in DEFAULT_FINDER_MODULES:
                if not default and c.kind == "class":
                    continue  # importlib's namespace is not resident: nothing to compare with
                c.lib = False
                detail = ("named like importlib's own finder, but it is " + ("an instance; importlib installs the class"
                          if c.kind == "instance" else "not the class importlib defines"))
            yield self._finding("import-hook", "sys.meta_path", f"meta_path[{i}]", e, detail, c=c)
        for i, e in enumerate(self.list_items(sysd.get("path_hooks")) or []):
            c = self.describe(e)
            zi = self.module_dict("zipimport").get("zipimporter")
            if (c.kind == "class" and c.name.endswith("zipimporter") and zi in (None, e)) or (
                    (c.origin or "").startswith("<frozen importlib._bootstrap_external>") and e not in self.claims):
                continue
            yield self._finding("import-hook", "sys.path_hooks", f"path_hooks[{i}]", e, c=c)
        imp = self._dict(self.interp.builtins).get("__import__")
        orig = self.mem.ptr(self.interp.address + self.h("interp_import_func"))
        if imp and orig and imp != orig:
            yield self._finding("import-hook", "builtins.__import__", "builtins", imp,
                                f"interp->import_func is {orig:#x}")

    def _builtins(self) -> Iterator[HookFinding]:
        bd = self._dict(self.interp.builtins)
        mod = self.modules().get("builtins")
        if mod and self.s.module_structure(mod):
            md = self.mem.ptr(mod + self.s.md_dict)
            if md != self.interp.builtins:
                yield HookFinding("builtins-hook", "builtins module", "interp->builtins", md or 0, "dict", "-",
                                  "suspicious", f"builtins module dict {md:#x} is not interp->builtins")
        for k, v in bd.items():
            if k == "__import__" or k.startswith("__") and k.endswith("__") and k not in ("__build_class__",):
                continue
            t = self.s._type_of(v)
            if t in (self.s.t_func, self.t_method):
                yield self._finding("builtins-hook", f"builtins.{k}", "builtins", v)
            elif t == self.t_cfunc:
                c = self.describe(v)
                if c.name.rsplit(".", 1)[-1] != k:
                    yield self._finding("builtins-hook", f"builtins.{k}", "builtins", v, "C function under another name", c)
            elif t and self.s.is_heap_type(t) and not self.s.subclass_of(t, self.s.t_type):
                if self._class_module(t) not in SITEBUILTINS:
                    yield self._finding("builtins-hook", f"builtins.{k}", "builtins", v)

    def _sys_hooks(self) -> Iterator[HookFinding]:
        sysd = self._dict(self.interp.sysdict)
        for k in SYS_HOOKS:
            cur, orig = sysd.get(k), sysd.get(f"__{k}__")
            if cur and orig and cur != orig:
                yield self._finding("sys-hook", f"sys.{k}", "sys", cur, f"sys.__{k}__ is {orig:#x}")
        th = self.module_dict("threading")
        # threading.__excepthook__ exists from 3.10; before that the default is _thread._excepthook
        cur, orig = th.get("excepthook"), th.get("__excepthook__") or self.module_dict("_thread").get("_excepthook")
        if cur and orig and cur != orig:
            yield self._finding("sys-hook", "threading.excepthook", "threading", cur)

    def _codecs(self) -> Iterator[HookFinding]:
        lst = self.mem.ptr(self.interp.address + self.h("interp_codec_search_path"))
        for i, e in enumerate(self.list_items(lst) or []):
            c = self.describe(e)
            if c.kind == "function" and c.name == "search_function" and "/encodings/__init__.py" in (c.origin or "") \
                    and e not in self.claims:
                continue
            yield self._finding("codec-hook", "codecs.register", f"search_path[{i}]", e, c=c)

    def _monkeypatch(self) -> Iterator[HookFinding]:
        md_def = self.o.get("module_object", "md_def")
        for mname, mod in self.modules().items():
            if not self.s.module_structure(mod):
                continue
            mdict = self.mem.ptr(mod + self.s.md_dict)
            is_c = bool(md_def is not None and self.mem.ptr(mod + md_def))
            for k, v in self._dict(mdict).items():
                if self.s._type_of(v) != self.s.t_func:
                    continue
                if mname == "sys" and (k in SYS_HOOKS or k == "__interactivehook__"):
                    continue  # documented assignment points (sys-hook check)
                g = self.mem.ptr(v + self.s.fn_globals)
                if g == mdict:
                    continue
                if not is_c and self._dict(g).get(k) == v:
                    continue  # re-export of a function defined under the same name elsewhere
                f = self._finding("monkeypatch", f"{mname}.{k}", "C module" if is_c else "module", v,
                                  "defined in another namespace" + ("" if is_c else " under another name"))
                if not is_c and f.severity == "info":
                    continue  # stdlib aliases / decorator wrappers (import x as _y, @contextmanager)
                deco = None if is_c else self._decorator(v, g, mdict)
                if deco:
                    f.severity, f.detail = "info", f"wrapper made by {deco}, a decorator this module imported"
                else:
                    why = None if is_c else self._instrumented(k, v, g, mdict)
                    if why:
                        f.severity, f.detail = "info", why
                yield f
        yield from self._methods()

    def _methods(self) -> Iterator[HookFinding]:
        """Methods of module-level classes that were replaced by code from outside any module."""
        seen = set()
        for mname, mod in self.modules().items():
            if not self.s.module_structure(mod):
                continue
            mdict = self.mem.ptr(mod + self.s.md_dict)
            for cname, cls in self._dict(mdict).items():
                if cls in seen or not (self.s.subclass_of(self.s._type_of(cls), self.s.t_type) and self.s.is_heap_type(cls)):
                    continue
                seen.add(cls)
                for k, v in self._dict(self.mem.ptr(cls + self.s.tp_dict)).items():
                    if self.s._type_of(v) != self.s.t_func:
                        continue
                    g = self.mem.ptr(v + self.s.fn_globals)
                    if g == mdict:
                        continue
                    detail = ""
                    if not self.s.code_claim(v) and not (self._lib_path(self._file_of(v)) and self._vanished(v)):  # a disguised library file name is always worth a row
                        code = self.mem.ptr(v + self.s.fn_code)
                        fn = self.s._str(self.mem.ptr(code + self.s.code_file), 1024) if is_canonical_user_ptr(code) else None
                        # generated methods (<string>, <attrs ...>) are python.structural's 1.12 rows
                        if not fn or fn.startswith("<") or self._lib_path(fn) or not self._dict(g) \
                                or self.s.module_by_globals(g) or self.s.imported_namespace(g):
                            continue
                        detail = "its globals are no module's namespace"
                    yield self._finding("monkeypatch", f"{mname}.{cname}.{k}", "class", v,
                                        "; ".join(x for x in ("method does not come from the class's module", detail) if x))

    # ------------------------------------------------- where code belongs --
    def _partial_target(self, obj: int, t: Optional[int]) -> Optional[int]:
        """``func`` of a ``functools.partial`` (a heap type from 3.10; read through its member table)."""
        if not t or (self.s.types.name(t) or "").rsplit(".", 1)[-1] != "partial" or not self.s.is_heap_type(t):
            return None
        return dict(self.v.slot_attrs(obj, t)).get("func")

    def _function_of(self, obj: Optional[int]) -> Optional[int]:
        """The Python function behind a function, bound method or ``functools.partial``."""
        t = self.s._type_of(obj) if is_canonical_user_ptr(obj) else None
        obj = self._partial_target(obj, t) or obj if t else obj
        t = self.s._type_of(obj) if is_canonical_user_ptr(obj) else None
        if t == self.t_method and t is not None:
            obj = self.mem.ptr(obj + self.h("method_im_func"))
            t = self.s._type_of(obj) if is_canonical_user_ptr(obj) else None
        return obj if t is not None and t == self.s.t_func else None

    def _file_of(self, fn: int) -> Optional[str]:
        code = self.mem.ptr(fn + self.s.fn_code)
        return self.s._str(self.mem.ptr(code + self.s.code_file), 1024) if is_canonical_user_ptr(code) else None

    def _other_file(self, fname: str, mfile: str) -> bool:
        """Is ``co_filename`` ``fname`` another source file than the module's ``__file__``?"""
        a, b = paths.norm(fname), paths.norm(mfile)
        if a == b or a + "c" == b or self.s._bundled_same_file(fname, mfile):
            return False
        if mfile.endswith(".pyc"):  # without a source, code objects keep the name they were built with
            return False
        # relative script name against an absolute __file__ (or the reverse): only the names compare
        return paths.is_file_path(fname) and paths.is_file_path(mfile) or paths.basename(a) != paths.basename(b)

    def foreign(self, fn: int) -> Optional[str]:
        """Why the code of function ``fn`` does not belong to the module it runs in, or None."""
        claim = self.s.code_claim(fn)
        if claim:
            return claim
        g, fname = self.mem.ptr(fn + self.s.fn_globals), self._file_of(fn)
        if not fname:
            return None
        if self._lib_path(fname):
            return self._vanished(fn)
        hit = self.s.module_by_globals(g)
        if hit is None:
            return None if not self._dict(g) or self.s.imported_namespace(g) else "its globals are no module's namespace"
        mfile = self.s._str(self._dict(g).get("__file__"), 1024)
        if fname.startswith("<"):
            return f"compiled from a string ({fname}) in module {hit[0]!r}"
        if mfile and self._other_file(fname, mfile):
            return f"its code was compiled from {fname}, but it runs in module {hit[0]!r} ({mfile})"
        return None

    def _class_functions(self, t: int) -> Dict[str, int]:
        """name -> function of class ``t``, as attribute lookup finds them (heap classes only)."""
        if t not in self._class_fns:
            names: Dict[str, int] = {}
            for base in self._mro(t):
                if self.s.is_heap_type(base):
                    for k, v in self._dict(self.mem.ptr(base + self.s.tp_dict)).items():
                        names.setdefault(k, v)
            self._class_fns[t] = {k: v for k, v in names.items() if self.s._type_of(v) == self.s.t_func}
        return self._class_fns[t]

    def _mro(self, t: int) -> List[int]:
        mro = self.mem.ptr(t + self.o.get("type_object", "tp_mro"))
        return self.v.tuple_items(mro, 64) if is_canonical_user_ptr(mro) else [t]

    def _foreign_object(self, obj: int) -> Optional[str]:
        """``foreign`` for any callable: a function, a method, or an instance / class by its methods."""
        fn = self._function_of(obj)
        if fn:
            return self.foreign(fn)
        t = self.s._type_of(obj)
        cls = obj if self.s.subclass_of(t, self.s.t_type) else t
        if not is_canonical_user_ptr(cls) or not self.s.is_heap_type(cls):
            return None
        for name, f in self._class_functions(cls).items():
            why = None if (self._file_of(f) or "<").startswith("<") else self.foreign(f)  # generated methods
            if why is None and self.s.module_by_globals(self.mem.ptr(f + self.s.fn_globals)) is None:
                why = self.foreign(f)
            if why:
                return f"method {name}: {why}"
        return None

    def instances(self) -> Dict[int, List[int]]:
        """class -> its instances on the GC lists (heap classes that define Python methods)."""
        if self._instances is None:
            self._instances = {}
            keep: Dict[int, bool] = {}
            for o in gc_objects(self.mem, self.rt, self.interp):
                t = self.s._type_of(o.address)
                if t not in keep:
                    keep[t] = bool(is_canonical_user_ptr(t) and self.s.is_heap_type(t)
                                   and not self.s.subclass_of(t, self.s.t_type) and self._class_functions(t))
                if keep[t]:
                    self._instances.setdefault(t, []).append(o.address)
        return self._instances

    def _nested_code(self, outer: int, inner: int, depth: int = 0) -> bool:
        """Is code object ``inner`` compiled inside ``outer`` (a constant of it, at any depth)?"""
        consts = self.mem.ptr(outer + self.co_consts)
        if depth > MAX_CODE_NESTING or not is_canonical_user_ptr(consts):
            return False
        codes = [c for c in self.v.tuple_items(consts, 4096)
                 if is_canonical_user_ptr(c) and self.s._type_of(c) == self.s.t_code]
        return inner in codes or any(self._nested_code(c, inner, depth + 1) for c in codes)

    def _makers(self, fn: int, g: int) -> List[Tuple[str, int]]:
        """(name, function) of the functions of ``fn``'s own module whose code contains the code of
        ``fn``, i.e. that can have made it; none when ``fn`` does not belong to that module."""
        code = self.mem.ptr(fn + self.s.fn_code)
        if self.s.module_by_globals(g) is None or self.foreign(fn) or not is_canonical_user_ptr(code):
            return []
        return [(name, f) for name, f in self._dict(g).items()
                if self.s._type_of(f) == self.s.t_func and self.mem.ptr(f + self.s.fn_globals) == g
                and self._nested_code(self.mem.ptr(f + self.s.fn_code), code)]

    def _wraps(self, fn: int, name: str, mdict: int, depth: int = 0) -> bool:
        """Does ``fn`` keep (in its closure, also through further wrappers) the function ``name`` that
        was defined in namespace ``mdict``, i.e. the one it stands in for?"""
        for _, v in self.v.closure(fn):
            if self.s._type_of(v) != self.s.t_func or v == fn:
                continue
            if self.mem.ptr(v + self.s.fn_globals) == mdict:
                if (self.s._str(self.mem.ptr(v + self.s.fn_qualname)) or "").rsplit(".", 1)[-1] == name:
                    return True
            elif depth < MAX_CODE_NESTING and self._wraps(v, name, mdict, depth + 1):
                return True
        return False

    def _instrumented(self, name: str, fn: int, g: int, mdict: int) -> Optional[str]:
        """Why wrapper ``fn``, installed from outside over the module's function ``name``, is ordinary
        instrumentation (``tracing.instrument(policy, ["scan"])``), or None. All of: a function of the
        wrapper's own, registered module made it; it still holds the function it stands in for; and
        a module of another package names that module (or the maker), so the application itself
        imports it. Injected code lacks the last point, or has no module at all. This is about
        origin only: what the wrapper does with the arguments has to be read."""
        makers = self._makers(fn, g)
        if not makers or not self._wraps(fn, name, mdict):
            return None
        home, mod = self.s.module_by_globals(g)
        wanted, top = {mod} | {f for _, f in makers}, home.split(".")[0]
        for other, m in self.modules().items():
            if other.split(".")[0] != top and self.s.module_structure(m) \
                    and wanted & set(self._dict(self.mem.ptr(m + self.s.md_dict)).values()):
                return (f"wrapper made by {home}.{makers[0][0]} around the module's own function; "
                        f"{home!r} is imported by {other!r}")
        return None

    def _decorator(self, fn: int, g: int, mdict: int) -> Optional[str]:
        """``module.function`` that made wrapper ``fn`` if the module with namespace ``mdict``
        could have used it as a decorator: it holds that function, or the module defining it.
        A wrapper installed from outside (``gateway.authorize = wrap(gateway.authorize)``) leaves
        no such reference."""
        makers = self._makers(fn, g)
        if not makers:
            return None
        home = self.s.module_by_globals(g)
        held = set(self._dict(mdict).values())
        # ``import pkg`` / ``import pkg.deco``: the name ``pkg`` leads to every submodule
        parts = home[0].split(".")
        mods = {self.modules().get(".".join(parts[:i])) for i in range(1, len(parts) + 1)} | {home[1]}
        for name, f in makers:
            if f in held or held & mods:
                return f"{home[0]}.{name}"
        return None

    # ------------------------------------------- tampering behind the name --
    def _code_swap(self) -> Iterator[HookFinding]:
        """Functions of a module (or its classes) whose code object was compiled from another file."""
        seen = set()
        for mname, mod in self.modules().items():
            if mod in seen or not self.s.module_structure(mod):
                continue
            seen.add(mod)
            mdict = self.mem.ptr(mod + self.s.md_dict)
            mfile = self.s._str(self._dict(mdict).get("__file__"), 1024)
            if not mfile:
                continue
            todo = [(mname, k, v) for k, v in self._dict(mdict).items()]
            for owner, k, v in todo:  # grows by the methods of the module's classes
                t = self.s._type_of(v) if is_canonical_user_ptr(v) else None
                if owner == mname and self.s.subclass_of(t, self.s.t_type) and self.s.is_heap_type(v):
                    todo += [(f"{mname}.{k}", n, m) for n, m in self._dict(self.mem.ptr(v + self.s.tp_dict)).items()]
                    continue
                if t != self.s.t_func or v in seen or self.mem.ptr(v + self.s.fn_globals) != mdict:
                    continue
                seen.add(v)
                fname = self._file_of(v)
                if fname and not fname.startswith("<") and self._other_file(fname, mfile):
                    f = self._finding("code-swap", f"{owner}.{k}", "function", v,
                                      f"the function belongs to {mname!r} ({mfile}), its code to another file: __code__ "
                                      "was replaced, or that file was executed in the module's namespace")
                    f.severity = "suspicious"
                    yield f

    def _instance_methods(self) -> Iterator[HookFinding]:
        # class name, attribute, code -> (row, instances): one function on many objects is one row, also
        # when a factory makes a new class of the same name for each object (django's lazy())
        rows: Dict[Tuple[str, int], Tuple[HookFinding, List[int]]] = {}
        for t, objs in self.instances().items():
            methods = self._class_functions(t)
            own = set(methods.values())
            for base in self._mro(t):  # overridden methods of base classes are the class's own code too
                own.update(self._dict(self.mem.ptr(base + self.s.tp_dict)).values() if self.s.is_heap_type(base) else ())
            for obj in objs:
                for k, v in self.v._storage_attrs(obj, t):
                    if k not in methods:
                        continue
                    fn = self._function_of(v)
                    if fn is None or fn in own:
                        continue
                    if self._lib_path(self._file_of(fn)) and not self.s.code_claim(fn) and \
                            self.mem.ptr(fn + self.s.fn_globals) == self.mem.ptr(methods[k] + self.s.fn_globals):
                        continue  # a library class adapting its own instances (ipaddress.IPv4Network.hosts)
                    name = f"{self._class_module(t)}.{self.s.types.name(t)}.{k}"
                    key = (name, self.mem.ptr(fn + self.s.fn_code) or 0)
                    if key in rows and rows[key][0].severity == self._finding("", "", "", v).severity:
                        rows[key][1].append(obj)
                        continue
                    row = self._finding("instance-method", name, f"instance {obj:#x}", v, "; ".join(x for x in (
                        f"instance attribute hides the class's method ({self.describe(methods[k]).origin})",
                        self.foreign(fn)) if x))
                    if key in rows:  # same code, judged differently (other globals): a row of its own
                        yield row
                    else:
                        rows[key] = row, [obj]
        for row, on in rows.values():
            if len(on) > 1:
                row.detail += f"; {len(on)} instances, also " + " ".join(f"{a:#x}" for a in on[1:MAX_SHOWN + 1]) \
                    + (" …" if len(on) > MAX_SHOWN + 1 else "")
            yield row

    # --------------------------------------------------------------- signals --
    def _image_data(self) -> List[Tuple[int, int]]:
        """Writable memory of the interpreter image with the anonymous part of its .bss;
        adjacent mappings are one range."""
        out: List[Tuple[int, int]] = []
        end = None
        for m in self.mappings:
            if self.rt.image and m.path == self.rt.image:
                end = m.end
            elif m.start != end or paths.is_file_path(m.path):
                continue
            if m.writable:
                if out and out[-1][1] == m.start:
                    out[-1] = (out[-1][0], m.end)
                else:
                    out.append((m.start, m.end))
        return out

    def signal_table(self) -> List[Tuple[int, int]]:
        """``[(signal number, handler object)]`` from CPython's C-level handler table, or [].

        The table (``Handlers`` up to 3.10, ``_PyRuntime.signals.handlers`` later) is an array of
        ``{int tripped; PyObject *func;}``. No offset is needed: it is the array of NSIG - 1 such
        entries after an empty one (signal 0) in which nearly all objects are the int 0
        (``SIG_DFL``) or None (a signal Python did not find in a state it knows)."""
        want = NSIG[self.rt.platform] - 1
        for lo, hi in self._image_data():
            pos = lo
            while pos < hi:
                size = min(1 << 20, hi - pos)
                raw = self.mem.read(pos, size)
                if raw is None:  # partly resident: page by page
                    raw = b"".join(self.mem.read(a, 4096) or bytes(4096) for a in range(pos, pos + size, 4096))
                words = struct.unpack(f"<{len(raw) // 8}Q", raw[: len(raw) // 8 * 8])
                for odd in (0, 1):  # which word of the pair is the pointer
                    run = 0
                    for i in range(odd, len(words), 2):
                        good = words[i] and is_canonical_user_ptr(words[i]) and (i == 0 or words[i - 1] & 0xFFFFFFFF <= 1)
                        run = run + 1 if good else 0
                        if run == want:
                            table = [(n + 1, words[i - 2 * (want - 1 - n)]) for n in range(want)]
                            if self._is_signal_table(table):
                                return table
                if pos + size >= hi:
                    break
                pos += size - 4096  # overlap: a table across a block border; whole pages, so that a
                # page missing from the dump never takes a part of its neighbour with it
        return []

    def _is_signal_table(self, table: List[Tuple[int, int]]) -> bool:
        kinds = {p: self.s.types.name(self.s._type_of(p)) for p in {p for _, p in table}}
        plain = sum(kinds[p] in ("int", "NoneType") and (kinds[p] != "int" or self.v.render(p, 0) in ("0", "1")) for _, p in table)
        return None not in kinds.values() and 4 * plain >= 3 * len(table) \
            and any(kinds[p] == "int" for _, p in table)

    def _signals(self) -> Iterator[HookFinding]:
        if self.interp.id not in (0, None):
            return  # one table per process
        names = SIGNALS[self.rt.platform]
        for num, h in self.signal_table():
            if self.s.types.name(self.s._type_of(h)) in ("int", "NoneType"):
                continue
            c = self.describe(h)
            if c.kind == "cfunction" and c.lib and c.name.endswith(".default_int_handler"):
                continue
            name = f"SIG{names[num]}" if num in names else f"SIGRTMIN+{num - 34}" if num >= 34 else f"signal {num}"
            yield self._ordinary("signal-handler", "signal.signal", name, h, c)

    def _ordinary(self, check: str, mechanism: str, target: str, obj: int, c: Callable) -> HookFinding:
        """A row for a feature applications use all the time: judged by ``foreign``, not by location."""
        f = self._finding(check, mechanism, target, obj, c=c)
        why = self._foreign_object(obj)
        if c.kind in ("function", "method", "partial", "instance", "class"):
            f.severity = "suspicious" if why or obj in self.claims else "info"
        if why and why not in f.detail:
            f.detail = "; ".join(x for x in (f.detail, why) if x)
        return f

    def _int(self, obj: Optional[int]) -> Optional[int]:
        text = self.v.render(obj, 0) if obj else ""
        return {"True": 1, "False": 0}.get(text, int(text) if text.lstrip("-").isdigit() else None)

    def _log_off(self) -> Iterator[HookFinding]:
        """Loggers that write nothing: ``disabled``, or an own level of CRITICAL and above; and
        ``logging.disable()``. Libraries and ``logging.config`` do this too, so it is ``info``."""
        base, managers = self.module_dict("logging").get("Logger"), set()
        if not base:
            return
        for t, objs in self.instances().items():
            if not self.s.subclass_of(t, base):
                continue
            for obj in objs:
                attrs = dict(self.v._storage_attrs(obj, t))
                name = self.s._str(attrs.get("name")) or f"{obj:#x}"
                level, off = self._int(attrs.get("level")), self._int(attrs.get("disabled"))
                if attrs.get("manager"):
                    managers.add(attrs["manager"])
                if off:
                    yield HookFinding("logger-off", f"{self.s.types.name(t)}.disabled", name, obj, "disabled=True", "-",
                                      "info", "this logger drops every record")
                elif level is not None and level >= LOG_CRITICAL:
                    # isEnabledFor() remembers its answers until a level changes: calls made since then
                    asked = sorted(x for x in (self._int(k) for k, v in self.v.dict_items(attrs["_cache"])
                                               if self._int(v) == 0) if x) if attrs.get("_cache") else []
                    detail = "this logger drops every record below its level"
                    if asked:
                        detail += "; since it was set, the program logged at " + ", ".join(
                            LOG_LEVELS.get(x, str(x)) for x in asked) + " and nothing was written"
                    yield HookFinding("logger-off", f"{self.s.types.name(t)}.level", name, obj,
                                      f"level={level}" + (f" ({LOG_LEVELS[level]})" if level in LOG_LEVELS else ""), "-",
                                      "info", detail)
        for m in managers:
            attrs = dict(self.v._storage_attrs(m, self.s._type_of(m)))
            level = self._int(attrs.get("_disable") or attrs.get("disable"))
            if level:
                yield HookFinding("logger-off", "logging.disable", "all loggers", m, f"disable={level}", "-", "info",
                                  f"records up to level {LOG_LEVELS.get(level, level)} are dropped for every logger")

    def _log_filters(self) -> Iterator[HookFinding]:
        base = self.module_dict("logging").get("Filterer")
        if not base:
            return
        for t, objs in self.instances().items():
            if not self.s.subclass_of(t, base):
                continue
            for obj in objs:
                attrs = dict(self.v._storage_attrs(obj, t))
                items = self.list_items(attrs.get("filters")) if attrs.get("filters") else None
                name = self.s._str(attrs.get("name")) or self.s._str(attrs.get("_name")) or f"{obj:#x}"
                for x in items or []:
                    if is_canonical_user_ptr(x) and self.s._type_of(x):
                        yield self._ordinary("log-filter", f"{self.s.types.name(t)}.filters", name, x, self.describe(x))
