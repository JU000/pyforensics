"""Object trees rooted at module namespaces (3.8-3.15), for ``python.objects``.

A module's globals are walked as a bounded tree:

* instances -> their attributes (``ValueReader.instance_attrs``: ``__dict__``,
  3.11/3.12 managed dicts and split values, 3.13+ inline values);
* classes (heap types only; built-in types are leaves) -> the class namespace (``tp_dict``): methods with their code location,
  class attributes, nested classes; ``--instances`` adds the live instances of each
  class found on the GC lists;
* dicts / lists / tuples / sets -> their items;
* functions -> the code object's file and first line, default values and closure
  variables; scalars, strings and bytes are rendered inline.

**Hidden namespaces**: code run with ``exec(code, some_dict)`` keeps its state in a globals
dict that no module owns, so no walk from ``sys.modules`` meets it. When the tree reaches a
function with such globals (a replaced method, a tool table entry), the namespace follows
the tree as ``<function path>.__globals__``, once per namespace.

``resolve(path)`` follows a dotted path (``__main__.agent.memory``) through module
globals, attributes, class namespaces, dict keys and a function's ``__globals__`` /
``__closure__``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterator, List, Optional, Set, Tuple

from . import heapwalk
from .memory import Mem, is_canonical_user_ptr
from .runtime import InterpreterInfo, RuntimeInfo
from .values import BYTESIO, DEQUE, STRINGIO, ValueReader

MAX_CHILDREN = 64
MAX_INSTANCES = 32
MAX_HIDDEN = 16  # hidden namespaces expanded after one tree
CONTAINERS = ("dict", "frozendict", "list", "tuple", "set", "frozenset", DEQUE)
LEAVES = ("str", "bytes", "int", "float", "complex", "bool", "NoneType", "code", "module",
          "builtin_function_or_method", "method_descriptor", "wrapper_descriptor", "getset_descriptor",
          "member_descriptor", STRINGIO, BYTESIO)
MODULE_DUNDERS = {"__name__", "__doc__", "__package__", "__loader__", "__spec__", "__file__",
                  "__cached__", "__builtins__", "__annotations__", "__path__", "__annotate__",
                  "__conditional_annotations__"}
CLASS_DUNDERS = {"__module__", "__qualname__", "__doc__", "__dict__", "__weakref__", "__slots__",
                 "__annotations__", "__firstlineno__", "__static_attributes__", "__orig_bases__",
                 "__parameters__", "__annotate__", "__annotations_cache__", "__classdictcell__"}


@dataclass
class Node:
    depth: int
    path: str
    name: str
    address: int
    type_name: str
    value: str


class Namespace:
    def __init__(self, mem: Mem, rt: RuntimeInfo, interp: InterpreterInfo, values: Optional[ValueReader] = None,
                 show_dunders: bool = False, show_imported: bool = False):
        self.mem, self.rt, self.interp = mem, rt, interp
        self.v = values or ValueReader(mem, rt)
        self.show_dunders, self.show_imported = show_dunders, show_imported
        f = self.v.f
        self.md_dict = f("module_object", "md_dict")
        self.tp_dict = f("type_object", "tp_dict")
        self.func_code = f("function_object", "func_code")
        self._instances: Optional[Dict[int, List[int]]] = None
        self._module_dicts: Optional[Set[int]] = None

    # -------------------------------------------------------------- lookup --
    def modules(self) -> Dict[str, int]:
        return self.v.str_dict(self.interp.modules) if is_canonical_user_ptr(self.interp.modules) else {}

    def module_globals(self, mod: int) -> List[Tuple[str, int]]:
        d = self.mem.ptr(mod + self.md_dict)
        return list(self.v.str_dict(d).items()) if is_canonical_user_ptr(d) else []

    def class_namespace(self, t: int) -> List[Tuple[str, int]]:
        d = self.mem.ptr(t + self.tp_dict) if self.tp_dict is not None else None
        return list(self.v.str_dict(d, 1 << 12).items()) if is_canonical_user_ptr(d) else []

    def is_type(self, p: int) -> bool:
        return self.v.types.is_type_object(p)

    def is_heap_type(self, t: int) -> bool:
        flags = self.mem.u64(t + self.v.f("type_object", "tp_flags")) or 0
        return bool(flags & self.v.f("type_object", "flag_heaptype"))

    def children(self, p: int) -> List[Tuple[str, int]]:
        """Named children of an object, or [] for leaves."""
        tn = self.v.type_name(p) or ""
        if tn == "module":
            return self.module_globals(p)
        if self.is_type(p):  # only classes created at run time (heap types), not built-in types
            return self.class_namespace(p) if self.is_heap_type(p) else []
        if tn in ("dict", "frozendict"):
            out = []
            for k, val in self.v.dict_items(p, 1 << 16):
                out.append((f"[{self.v.render(k, 0)}]", val))
                if len(out) >= MAX_CHILDREN:
                    break
            return out
        if tn in ("list", "tuple"):
            items = self.v.list_items(p) if tn == "list" else self.v.tuple_items(p)
            return [(f"[{i}]", x) for i, x in enumerate(items[:MAX_CHILDREN])]
        if tn == DEQUE or not tn and self.v.maybe_deque(p):
            return [(f"[{i}]", x) for i, x in enumerate((self.v.deque_items(p) or [])[:MAX_CHILDREN])]
        if tn in ("set", "frozenset"):
            return [(f"{{{i}}}", x) for i, x in enumerate(self.v.set_items(p)[:MAX_CHILDREN])]
        if tn == "cell":
            return [("cell_contents", self.mem.ptr(p + self.v.f("cell_object", "ob_ref")))]
        # a heap type may claim a built-in's name (2.2 type name spoofing): only real
        # (static) built-in types are leaves; instances of heap types are expanded
        t = self.mem.ptr(p + self.v.ob_type)
        if (tn in LEAVES or tn in ("function", "bytearray")) and not (t and self.is_heap_type(t)):
            return []
        return self.v.instance_attrs(p)

    def resolve(self, path: str) -> Optional[Tuple[str, int]]:
        """Follow ``module.attr.attr`` (the longest module name in sys.modules wins)."""
        mods = self.modules()
        parts = path.split(".")
        for cut in range(len(parts), 0, -1):
            name = ".".join(parts[:cut])
            if name in mods:
                cur = mods[name]
                break
        else:
            return None
        for part in parts[cut:]:
            kids = dict(self.children(cur))
            if part in ("__globals__", "__closure__") and self.v.type_name(cur) == "function":
                g = self.function_globals(cur)
                clo = self.mem.ptr(cur + self.v.f("function_object", "func_closure"))
                kids = {k: v for k, v in (("__globals__", g), ("__closure__", clo)) if v}
            if part not in kids:
                kids = {k.strip("[]'\""): v for k, v in kids.items()}
            if part not in kids:
                return None
            cur = kids[part]
        return path, cur

    # --------------------------------------------------- hidden namespaces --
    def function_globals(self, fn: int) -> Optional[int]:
        g = self.mem.ptr(fn + self.v.f("function_object", "func_globals"))
        return g if is_canonical_user_ptr(g) else None

    def hidden_globals(self, fn: int) -> Optional[int]:
        """The globals dict of function ``fn`` when no ``sys.modules`` entry owns it."""
        if self._module_dicts is None:
            self._module_dicts = {self.mem.ptr(m + self.md_dict) or 0 for m in self.modules().values()
                                  if is_canonical_user_ptr(m)}
        g = self.function_globals(fn)
        if not g or g in self._module_dicts or self.v.type_name(g) != "dict":
            return None
        name = self.v.str_dict(g, 64).get("__name__")  # collections.namedtuple's __new__: nothing to see
        return None if name and (self.v.str_(name, 64) or "").startswith("namedtuple_") else g

    def _namespace_nodes(self, path: str, g: int, depth: int, level: int, seen: Set[int]) -> Iterator[Node]:
        items = self.v.str_dict(g, 1 << 12)
        gname = self.v.render(items["__name__"], 0) if "__name__" in items else "without __name__"
        yield Node(level, path, path.rsplit(".", 1)[-1], g, "dict",
                   f"<namespace {gname} of no module in sys.modules: {len(items)} names>")
        if g in seen or level >= depth:
            return
        seen.add(g)
        for k, child in items.items():
            if not self.show_dunders and k in MODULE_DUNDERS or not self.show_imported and self.v.type_name(child) in (
                    "module", "builtin_function_or_method"):
                continue
            yield from self._walk(f"{path}.{k}", k, child, level + 1, depth, None, seen)

    def walk_address(self, addr: int, depth: int, instances: bool = False) -> Iterator[Node]:
        """The object at ``addr``; for a function also its closure and globals, for a dict
        that looks like a namespace its names."""
        path = f"<{addr:#x}>"
        tn = self.v.type_name(addr)
        if tn == "function":
            tn_, val = self._describe(addr)
            yield Node(0, path, path, addr, tn_, val)
            seen: Set[int] = {addr}
            for k, v in self.v.closure(addr):
                yield from self._walk(f"{path}.__closure__.{k}", k, v, 1, depth, None, seen)
            g = self.function_globals(addr)
            if g and self.hidden_globals(addr):
                yield from self._namespace_nodes(f"{path}.__globals__", g, max(depth, 2), 1, seen)
        elif tn == "dict" and "__builtins__" in self.v.str_dict(addr, 1 << 12):
            yield from self._namespace_nodes(path, addr, depth, 0, set())
        else:
            yield from self.walk(path, addr, depth, instances)

    # ----------------------------------------------------------- instances --
    def instances_of(self, t: int) -> List[int]:
        if self._instances is None:
            self._instances = {}
            for obj in heapwalk.gc_objects(self.mem, self.rt, self.interp):
                ot = self.v.type_of(obj.address)
                if ot is not None and not self.v.types.is_builtin(ot):
                    self._instances.setdefault(ot, []).append(obj.address)
        return self._instances.get(t, [])

    # ---------------------------------------------------------------- walk --
    def _describe(self, p: int) -> Tuple[str, str]:
        p = self.v.untag(p) or 0
        if not p:
            return "NULL", "<NULL>"
        if p in self.v.singletons:
            return type(None).__name__ if self.v.singletons[p] == "None" else "bool", self.v.singletons[p]
        tn = self.v.type_name(p) or "?"
        if self.is_type(p):
            return "type", f"<class {self.v.types.name(p) or hex(p)}>"
        if tn == "function":
            code = self.mem.ptr(p + self.func_code)
            fn = self.v.str_(self.mem.ptr(code + self.v.f("code_object", "filename")), 256) if code else None
            line = self.mem.i32(code + self.v.f("code_object", "firstlineno")) if code else None
            return tn, f"{self.v.render(p, 0)} {fn}:{line}{self.v.function_defaults(p)}{self.v.function_closure(p, 2)}"
        depth = 1 if tn in CONTAINERS or tn == "?" else 0
        return tn, self.v.render(p, depth)

    def walk(self, root_path: str, root: int, depth: int, instances: bool = False) -> Iterator[Node]:
        """The tree under ``root``; each object is expanded once, at the first path that
        reaches it. With ``instances``, the live instances of every class met on the way
        follow the tree in one section per class (``Class<instance i>``), expanded
        there only if no path of the tree already did."""
        seen: Set[int] = set()
        classes: List[Tuple[str, int, int]] = []
        hidden: Dict[int, str] = {}
        for node in self._tree(root_path, root, depth, instances, seen, classes):
            if node.type_name == "function":
                g = self.hidden_globals(node.address)
                if g and g not in seen:
                    hidden.setdefault(g, f"{node.path}.__globals__")
            yield node
        for g, path in list(hidden.items())[:MAX_HIDDEN]:
            yield from self._namespace_nodes(path, g, depth, 0, seen)
        if len(hidden) > MAX_HIDDEN:
            yield Node(0, f"{root_path}<hidden>", "<hidden>", 0, "",
                       f"… {len(hidden) - MAX_HIDDEN} more namespaces of no module (python.structural lists their functions)")

    def _tree(self, root_path: str, root: int, depth: int, instances: bool, seen: Set[int],
              classes: List[Tuple[str, int, int]]) -> Iterator[Node]:
        yield from self._walk(root_path, root_path.rsplit(".", 1)[-1], root, 0, depth, classes if instances
                              else None, seen, root_is_module=self.v.type_name(root) == "module")
        for path, t, level in classes:
            objs = self.instances_of(t)
            yield Node(level, path, path.rsplit(".", 1)[-1], t, "type",
                       f"<class {self.v.types.name(t) or hex(t)}>: {len(objs)} live instance(s)")
            for i, obj in enumerate(objs[:MAX_INSTANCES]):
                yield from self._walk(f"{path}<instance {i}>", f"<instance {i}>", obj, level + 1,
                                      level + 1 + max(depth - level - 1, 1), None, seen)

    def _walk(self, path: str, name: str, p: int, level: int, depth: int,
              classes: Optional[List[Tuple[str, int, int]]], seen: Set[int],
              root_is_module: bool = False) -> Iterator[Node]:
        p = self.v.untag(p) or 0
        tn, val = self._describe(p)
        yield Node(level, path, name, p, tn, val)
        if level >= depth or not is_canonical_user_ptr(p) or p in seen or p in self.v.singletons:
            return
        if tn == "module" and level > 0:  # do not descend into imported modules
            return
        seen.add(p)
        is_class = self.is_type(p)
        skip = set() if self.show_dunders else (MODULE_DUNDERS if tn == "module" else CLASS_DUNDERS if is_class
                                                 else set())
        for k, child in self.children(p):
            if k in skip:
                continue
            if root_is_module and level == 0 and not self.show_imported and self._imported_elsewhere(child, p):
                continue
            yield from self._walk(f"{path}.{k}" if not k.startswith(("[", "{")) else f"{path}{k}", k, child,
                                  level + 1, depth, classes, seen)
        if is_class and classes is not None and self.is_heap_type(p):
            classes.append((path, p, level))

    def _imported_elsewhere(self, child: int, module: int) -> bool:
        """Skip names a module merely imported (other modules, and classes/functions whose
        ``__module__`` is another module) so a module's own definitions stand out."""
        child = self.v.untag(child) or 0
        tn = self.v.type_name(child)
        if tn == "module":
            return True
        if tn in ("builtin_function_or_method",):
            return True
        own = self.v.str_(self.mem.ptr(module + self.v.f("module_object", "md_name")), 256)
        if tn == "function":  # code whose globals belong to no module was not imported
            g = self.mem.ptr(child + self.v.f("function_object", "func_globals"))
            return g != self.mem.ptr(module + self.md_dict) and self.hidden_globals(child) is None
        if self.is_type(child) and own:
            mod_name = dict(self.class_namespace(child)).get("__module__")
            ms = self.v.str_(mod_name, 256) if mod_name else None
            return ms is not None and ms != own
        return False
