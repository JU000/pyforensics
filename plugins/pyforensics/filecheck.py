"""Module code in memory against the module's file in the OS file cache
(``python.modules --verify``).

A module can be changed after it was loaded, or loaded from a file that was put back
afterwards: the process runs one version, the disk shows another. Memory often holds both
- the code objects, and the file's pages in the kernel's cache. Two comparisons:

* **.pyc, exact**: every live code object of the module against the code object of the same
  name and line in the cached ``.pyc`` - bytecode (de-specialised), constants, names, locals.
* **.py, structural**: the source is parsed into a syntax tree (``ast.parse``: nothing is
  compiled or executed) and every code object must correspond to it: a definition of that
  name on that line, only names and constants that occur there, no name and no statement of
  the source missing, no line outside the definition. This does not depend on the target's compiler,
  but a change that keeps all of these (``<`` to ``<=``) is not seen.

Two kinds of values live outside code objects, so a change leaves the code untouched. Both are
compared with the source where it states them as literals (``against_values``):

* **default arguments**: ``f.__defaults__`` / ``__kwdefaults__`` can be assigned at run time;
* **module constants**: a name bound once at module level to an immutable literal (or
  ``re.compile(<literal>)``) that nothing in the file rebinds. Other modules may set such a name
  legitimately (``config.DEBUG = True``): the row states the two values, not who is right.

The cached ``.pyc`` itself is checked against the source too: a poisoned ``.pyc`` next to a
clean ``.py`` is what the import system executes.

A difference is a fact about two versions, not a verdict: a package upgraded under a
running service differs as well. A match says that memory and file agree, not that either
is benign.
"""

from __future__ import annotations

import ast
import re
import struct
import warnings
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Iterator, List, Optional, Set, Tuple

from . import marshal_fmt
from .marshal_fmt import Code

MAX_SOURCE = 1 << 22  # bytes; the largest standard-library file is under 1 MiB
MAX_SHOWN = 4  # differences spelled out per module and file
MAX_ITEMS = 5  # names / constants spelled out per difference

#: names the compiler puts into code objects without a counterpart in the source
IMPLICIT = frozenset((
    ".0", "__class__", "__classdict__", "__classdictcell__", "__conditional_annotations__", "__name__", "__module__",
    "__qualname__", "__doc__", "__annotations__", "__annotate__", "__annotate_func__", "__type_params__",
    "__static_attributes__", "__firstlineno__", "__classcell__", "__orig_bases__", "__build_class__",
    "__path__", "AssertionError", "NotImplementedError", "format", "return", ".type_params", ".generic_base",
    ".defaults", ".kwdefaults", ".bases", ".kwds", ".format", "__exit__", "__enter__", "__aexit__", "__aenter__"))
_COMP = {ast.ListComp: "<listcomp>", ast.SetComp: "<setcomp>", ast.DictComp: "<dictcomp>", ast.GeneratorExp: "<genexpr>"}
_LAZY = re.compile(rb"(?m)^([ \t]*)lazy[ \t]+(?=import\b|from\b)")
_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)


@dataclass
class CachedFile:
    """A file as the OS file cache holds it. ``state``: ``cached`` (every page), ``partial``,
    ``not cached`` (known, no data), ``absent`` (the kernel recorded that the path does not
    exist), ``too large`` (over MAX_SOURCE), ``unknown`` (no trace of the path)."""
    path: str
    state: str = "unknown"
    data: Optional[bytes] = None
    size: Optional[int] = None
    mtime: Optional[float] = None
    changed: Optional[float] = None  # inode change time (Linux ctime): not settable with utime()
    pages: str = ""
    broken_link: str = ""  # symbolic link on the way whose target is no longer in memory


@dataclass
class Check:
    """Outcome of one comparison."""
    result: str  # match | differs | <why not compared>
    compared: int = 0
    diffs: List[str] = field(default_factory=list)
    where: List[Tuple[str, int]] = field(default_factory=list)  # (name, line) of each difference
    traced: int = 0  # code objects instrumented for sys.settrace / sys.monitoring (3.12+)


# ------------------------------------------------------------------- source --
UNKNOWN = type("Unknown", (), {"__repr__": lambda self: "?"})()  # a value the source does not state as a literal


@dataclass
class Defaults:
    """Default values of one function: positional ones, keyword-only ones, and the names of the
    parameters the positional ones belong to (source only)."""
    values: Tuple[Any, ...] = ()
    keywords: Dict[str, Any] = field(default_factory=dict)
    names: Tuple[str, ...] = ()


@dataclass
class SourceValues:
    """What ``SourceTree.defaults`` and ``SourceTree.constants`` found in a file."""
    defaults: Dict[Tuple[str, int], List[Defaults]]
    constants: Dict[str, Tuple[Any, int, bool]]


def literal(node: ast.AST) -> Any:
    """Value of an immutable literal, else UNKNOWN. ``ast.literal_eval`` builds, it does not run code."""
    try:
        v = ast.literal_eval(node)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return UNKNOWN
    return v if _immutable(v) else UNKNOWN


def _immutable(v: Any) -> bool:
    return all(map(_immutable, v)) if isinstance(v, tuple) else \
        v is None or isinstance(v, (str, bytes, int, float, complex)) or v is Ellipsis


class SourceTree:
    """Definitions of a Python source file, as far as code objects reflect them."""

    def __init__(self, data: bytes):
        if len(data) > MAX_SOURCE:
            raise ValueError("source too large")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # invalid escapes etc. in the examined file
            try:
                self.tree = ast.parse(data)
            except SyntaxError:  # 3.15 ``lazy import`` read by an older Python: drop the keyword
                self.tree = ast.parse(_LAZY.sub(rb"\1", data))
        #: (code object name, first line) -> nodes
        self.scopes: Dict[Tuple[str, int], List[ast.AST]] = {}
        self.lines: Dict[str, List[int]] = {}
        self._facts: Dict[int, "_Facts"] = {}
        self._add("<module>", 0, self.tree)
        self.scopes[("__annotate__", -1)] = [self.tree]  # 3.14+: starts at any of the annotations
        for node in ast.walk(self.tree):
            for name, line in _scope_names(node):
                self._add(name, line, node)
            if isinstance(node, ast.JoinedStr):  # up to 3.11, lines inside f-strings are unreliable
                for inner in ast.walk(node):
                    for name, _line in _scope_names(inner):
                        self.scopes.setdefault((name, -1), []).append(inner)

    def _add(self, name: str, line: int, node: ast.AST) -> None:
        self.scopes.setdefault((name, line), []).append(node)
        self.lines.setdefault(name, []).append(line)

    def defaults(self) -> Dict[Tuple[str, int], List["Defaults"]]:
        """(function name, first line) -> default values its ``def`` states."""
        out: Dict[Tuple[str, int], List[Defaults]] = {}
        for node in ast.walk(self.tree):
            if isinstance(node, _FUNC):
                a = node.args
                d = Defaults(tuple(literal(x) for x in a.defaults),
                             {k.arg: literal(v) for k, v in zip(a.kwonlyargs, a.kw_defaults) if v is not None},
                             tuple(x.arg for x in getattr(a, "posonlyargs", []) + a.args)[-len(a.defaults):]
                             if a.defaults else ())
                out.setdefault((node.name, min([node.lineno] + [x.lineno for x in node.decorator_list])), []).append(d)
        return out

    def constants(self) -> Dict[str, Tuple[Any, int, bool]]:
        """Module-level name -> (literal value, line, is it the pattern of ``re.compile``) for names
        with a single binding in the module's own code and no ``global`` statement."""
        bound: Dict[str, int] = {}
        found: Dict[str, Tuple[Any, int, bool]] = {}
        todo: List[ast.AST] = list(self.tree.body)
        while todo:
            n = todo.pop()
            names = [n.id] if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load) else []
            if isinstance(n, _FUNC + (ast.ClassDef,)):
                names = [n.name]
            elif isinstance(n, (ast.Import, ast.ImportFrom)):
                names = [(x.asname or x.name).split(".")[0] for x in n.names]
            elif isinstance(n, ast.ExceptHandler) and n.name:
                names = [n.name]
            elif type(n).__name__ in ("MatchAs", "MatchStar", "MatchMapping"):
                names = [x for x in (getattr(n, "name", None), getattr(n, "rest", None)) if x]
            for x in names:
                bound[x] = bound.get(x, 0) + 1
            value = getattr(n, "value", None)
            target = n.targets[0] if isinstance(n, ast.Assign) and len(n.targets) == 1 else \
                n.target if isinstance(n, ast.AnnAssign) else None
            if isinstance(target, ast.Name) and value is not None:
                rx = isinstance(value, ast.Call) and len(value.args) == 1 and not value.keywords \
                    and isinstance(value.func, ast.Attribute) and value.func.attr == "compile" \
                    and isinstance(value.func.value, ast.Name) and value.func.value.id == "re"
                v = literal(value.args[0] if rx else value)
                if v is not UNKNOWN and (v is not None or rx):  # ``X = None``: filled in later
                    found[target.id] = (v, n.lineno, rx)
            if not isinstance(n, _FUNC + (ast.ClassDef, ast.Lambda)):  # other scopes
                todo += list(ast.iter_child_nodes(n))
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Global):
                bound.update((x, 2) for x in n.names)
            elif isinstance(n, ast.Name) and n.id in ("globals", "exec") or \
                    isinstance(n, ast.ImportFrom) and any(x.name == "*" for x in n.names):
                return {}  # names may be rebound without naming them
        return {k: v for k, v in found.items() if bound.get(k) == 1}

    def find(self, name: str, line: int) -> List[ast.AST]:
        if name == "<module>":
            return [self.tree]
        return self.scopes.get((name, line)) or self.scopes.get((name, -1), [])

    def facts(self, node: ast.AST) -> "_Facts":
        f = self._facts.get(id(node))
        if f is None:
            whole = None if node is self.tree else self.facts(self.tree).idents
            f = self._facts[id(node)] = _Facts(node, whole)
        return f


def _scope_names(node: ast.AST) -> Iterator[Tuple[str, int]]:
    """Code objects the compiler makes for a node: (co_name, co_firstlineno)."""
    if isinstance(node, _FUNC + (ast.ClassDef,)):
        line = min([node.lineno] + [d.lineno for d in node.decorator_list])
        yield node.name, line
        if getattr(node, "type_params", None):  # 3.12+
            yield f"<generic parameters of {node.name}>", line
            yield f"<generic parameters of {node.name}>", node.lineno
        yield "__annotate__", line  # 3.14+, PEP 649
        yield "__annotate__", node.lineno
        if isinstance(node, ast.ClassDef) and node.body:
            yield "__annotate__", node.body[0].lineno
    elif isinstance(node, ast.Lambda):
        yield "<lambda>", node.lineno
    elif type(node) in _COMP:
        yield _COMP[type(node)], node.lineno
    elif type(node).__name__ == "TypeAlias":
        yield node.name.id, node.lineno
        yield f"<generic parameters of {node.name.id}>", node.lineno
    elif type(node).__name__ in ("TypeVar", "ParamSpec", "TypeVarTuple"):
        yield node.name, node.lineno


class _Facts:
    """What a definition's source text can contribute to its code objects."""

    def __init__(self, node: ast.AST, file_idents: Optional[Set[str]] = None):
        self.idents: Set[str] = set()  # every identifier in the definition
        self.required: Set[str] = set()  # identifiers its code objects must mention
        self.file_idents = file_idents
        self.docs: Set[str] = set()  # docstrings (3.13+: stored unindented) and annotations, squeezed
        self.consts: Set[Any] = set()
        self.texts: List[str] = []
        self.folds = False  # contains constant expressions the compiler may fold
        self.first = getattr(node, "lineno", 0)
        self.last = getattr(node, "end_lineno", None)
        if isinstance(node, _FUNC + (ast.ClassDef,)):
            self.first = min([node.lineno] + [d.lineno for d in node.decorator_list])
        self.class_line = self.first if isinstance(node, ast.ClassDef) else None
        for n in ast.walk(node):
            self._collect(n)
        body = node.body if isinstance(getattr(node, "body", None), list) else [node.body] \
            if isinstance(node, ast.Lambda) else []
        for stmt in body:
            self._require(stmt)
        self.statements: List[Tuple[int, int]] = []  # lines of statements that must leave code
        if isinstance(getattr(node, "body", None), list):
            self._block(node.body)

    def _collect(self, n: ast.AST) -> None:
        add = self.idents.add
        if isinstance(n, ast.Name):
            add(n.id)
        elif isinstance(n, ast.Attribute):
            add(n.attr)
        elif isinstance(n, ast.arg):
            add(n.arg)
        elif isinstance(n, ast.keyword) and n.arg:
            add(n.arg)
        elif isinstance(n, ast.alias):
            for s in (n.name, n.asname):
                if s:
                    add(s)
                    self.idents.update(s.split("."))
        elif isinstance(n, ast.ImportFrom):
            self.consts.add(_key(n.level))
            add(n.module or "")  # ``from . import x``: an empty module name
            self.idents.update((n.module or "").split("."))
        elif isinstance(n, _FUNC + (ast.ClassDef,)):
            add(n.name)
            self.docs.add(_squeeze(ast.get_docstring(n, clean=False)))
        elif isinstance(n, ast.ExceptHandler) and n.name:
            add(n.name)
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            self.idents.update(n.names)
        elif isinstance(n, ast.Constant):
            v = n.value
            self.consts.add(_key(v))
            if isinstance(v, (str, bytes)):
                self.texts.append(v if isinstance(v, str) else v.decode("latin-1"))
        elif isinstance(n, (ast.BinOp, ast.UnaryOp)):
            ops = (n.left, n.right) if isinstance(n, ast.BinOp) else (n.operand,)
            if all(isinstance(o, (ast.Constant, ast.BinOp, ast.UnaryOp, ast.Tuple)) for o in ops):
                self.folds = True
        elif isinstance(n, ast.Subscript) and isinstance(n.value, ast.Constant):
            self.folds = True
        elif isinstance(n, ast.Module):
            self.docs.add(_squeeze(ast.get_docstring(n, clean=False)))
        if type(n).__name__ in ("MatchMapping", "MatchSequence", "MatchClass"):  # length checks
            for f in ("keys", "patterns", "kwd_patterns"):
                size = len(getattr(n, f, ()))
                self.consts.update((_key(size), _key(max(size - 1, 0))))  # - 1: a starred item
        for f in ("annotation", "returns"):  # ``from __future__ import annotations``: kept as text
            v = getattr(n, f, None)
            if isinstance(v, ast.AST):
                self.docs.add(_squeeze(ast.unparse(v)))
        for f in ("name", "rest"):  # match patterns, type parameters
            v = getattr(n, f, None)
            if isinstance(v, str):
                add(v)
        for v in getattr(n, "kwd_attrs", ()) or ():
            add(v)

    def _require(self, n: ast.AST) -> None:
        """Names in statements the compiler always generates code for (not: annotations,
        assertions, branches on a constant, nested definitions - those are checked themselves)."""
        if isinstance(n, _FUNC + (ast.ClassDef, ast.Lambda, ast.Assert) + tuple(_COMP)):
            return
        if type(n).__name__ == "TypeAlias":
            return
        if isinstance(n, (ast.If, ast.While, ast.IfExp)) and _constant_test(n.test):
            return
        if isinstance(n, ast.BoolOp) and any(_constant_test(v) for v in n.values):
            return
        if isinstance(n, ast.AnnAssign):
            if n.value is not None:
                self._require(n.value)
            return
        if isinstance(n, ast.Expr) and isinstance(n.value, (ast.Constant, ast.Name)):
            return
        if isinstance(n, ast.Name) and n.id != "__debug__":
            self.required.add(n.id)
        elif isinstance(n, ast.Attribute):
            self.required.add(n.attr)
        for c in ast.iter_child_nodes(n):
            self._require(c)


    def _block(self, stmts: List[ast.stmt]) -> None:
        """Simple statements the compiler cannot drop: up to the first one that may end the
        block, outside branches on a constant and nested definitions."""
        for s in stmts:
            if isinstance(s, (ast.Assign, ast.AugAssign, ast.Raise, ast.Delete)) \
                    or isinstance(s, ast.Expr) and isinstance(s.value, (ast.Call, ast.Await, ast.Yield)) \
                    or isinstance(s, ast.Return) and s.value is not None and not isinstance(s.value, ast.Constant):
                self.statements.append((s.lineno, s.end_lineno or s.lineno))
            elif isinstance(s, (ast.If, ast.While)) and _constant_test(s.test):
                return  # may be dropped, or loop for ever
            elif not isinstance(s, _FUNC + (ast.ClassDef,)):
                for part in ("body", "orelse", "finalbody"):
                    self._block(getattr(s, part, None) or [])
                for part in list(getattr(s, "handlers", ())) + list(getattr(s, "cases", ())):
                    self._block(part.body)
            if _may_end(s):
                return


def _may_end(s: ast.stmt) -> bool:
    """Whether the statements after ``s`` may be unreachable (in doubt: yes)."""
    if isinstance(s, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
        return True
    if isinstance(s, ast.Assert):
        return _constant_test(s.test)  # ``assert False``
    blocks = [getattr(s, part, None) or [] for part in ("body", "orelse", "finalbody")]
    if isinstance(s, ast.If):
        return all(any(map(_may_end, b)) for b in blocks[:2])
    if hasattr(s, "cases"):
        return all(any(map(_may_end, c.body)) for c in s.cases)
    if hasattr(s, "handlers"):
        ends = [any(map(_may_end, b)) for b in blocks]
        return ends[2] or (ends[0] or ends[1]) and all(any(map(_may_end, h.body)) for h in s.handlers)
    if isinstance(s, (ast.With, ast.AsyncWith)):
        return any(map(_may_end, blocks[0]))
    return False


def _constant_test(n: ast.AST) -> bool:
    return any(isinstance(x, ast.Constant) or (isinstance(x, ast.Name) and x.id == "__debug__")
               for x in ([n] + ([n.operand] if isinstance(n, ast.UnaryOp) else [])
                         + (list(n.values) if isinstance(n, ast.BoolOp) else [])))


def _key(v: Any) -> Any:
    """Constant with its type: ``1 == True == 1.0`` must stay three constants."""
    return v if isinstance(v, str) else (type(v).__name__, repr(v))


def _squeeze(text: Optional[str]) -> str:
    return "".join((text or "").split()).replace('"', "'")


def _spellings(name: str) -> Tuple[str, ...]:
    """A name and what it can stand for in the source if it is mangled: ``_Class__attr`` ->
    ``__attr``. The class name may hold ``__`` itself (``_proxy____cast``)."""
    if not name.startswith("_") or name.startswith("__"):
        return (name,)
    return (name,) + tuple(name[i:] for i in range(2, len(name) - 2) if name.startswith("__", i))


def _known(name: str, idents: Set[str]) -> bool:
    return any(s in idents for s in _spellings(name))


def _flat(consts: Iterable[Any]) -> Iterator[Any]:
    for c in consts:
        if isinstance(c, (tuple, frozenset, set)):
            yield from _flat(c)
        elif isinstance(c, marshal_fmt.Slice):
            yield from _flat((c.start, c.stop, c.step))
        elif not isinstance(c, Code):
            yield c


def _locals(c: Code) -> Tuple[str, ...]:
    """Local, cell and free variable names (up to 3.10 three separate tuples)."""
    return tuple(c.localsplusnames) or tuple(c.varnames) + tuple(c.cellvars) + tuple(c.freevars)


def _names(c: Code) -> Set[str]:
    return {v for x in c.walk() for n in x.names + _locals(x) for v in _spellings(n)}


def _show(items: Iterable[Any]) -> str:
    items = sorted((i if isinstance(i, str) else repr(i)) for i in items)
    text = ", ".join(i if len(i) <= 40 else i[:37] + "..." for i in items[:MAX_ITEMS])
    return text + (f", +{len(items) - MAX_ITEMS}" if len(items) > MAX_ITEMS else "")


def _label(c: Code) -> str:
    return f"{c.qualname or c.name} (line {c.firstlineno})"


def against_source(codes: Iterable[Code], src: SourceTree, lines=None) -> Check:
    """Code objects (each checked by itself) against the parsed source. ``lines(code)``
    gives the source lines a code object covers, or None."""
    chk = Check("match")
    for c in codes:
        chk.compared += 1
        nodes = src.find(c.name, c.firstlineno)
        if not nodes:
            at = src.lines.get(c.name)
            if at and not c.name.startswith("<") and c.name != "__annotate__":
                chk.diffs.append(f"{_label(c)}: defined at line {', '.join(map(str, sorted(set(at))[:3]))} in the file")
            else:
                chk.diffs.append(f"{_label(c)}: not in the file")
            chk.where.append((c.name, c.firstlineno))
            continue
        reasons = [_mismatch(c, src.facts(n), lines) for n in nodes]
        if all(reasons):
            chk.diffs.append(f"{_label(c)}: {min(reasons, key=len)}")
            chk.where.append((c.name, c.firstlineno))
    if chk.diffs:
        chk.result = "differs"
    return chk


def _mismatch(c: Code, f: _Facts, lines=None) -> Optional[str]:
    extra = {n for n in c.names + _locals(c) if n not in f.idents and n not in IMPLICIT
             and not _known(n, f.idents) and not all(p in f.idents for p in n.split("."))}
    if extra:
        return f"names not in the file: {_show(extra)}"
    if c.name not in ("__annotate__",) and not c.name.startswith("<generic") and f.required:
        have = _names(c)
        gone = f.required - have
        if gone:
            return f"names of the file missing in memory: {_show(gone)}"
    odd = [v for v in _flat(c.consts) if not _const_ok(v, f)]
    if odd:
        return f"constants not in the file: {_show(repr(v) for v in odd)}"
    have = lines(c) if lines and (c.name == "<module>" or not c.name.startswith("<")) else None
    if have and f.last and c.name != "__annotate__" and (min(have) < f.first or max(have) > f.last):
        return f"lines {min(have)}-{max(have)}, in the file {f.first}-{f.last}"
    if have and c.name != "__annotate__":
        dead = [a for a, b in f.statements if have.isdisjoint(range(a, b + 1))]
        if dead:
            return f"no code for line {', '.join(map(str, dead[:MAX_ITEMS]))}" + (" ..." if len(dead) > MAX_ITEMS else "")
    return None


def _const_ok(v: Any, f: _Facts) -> bool:
    if v is None or isinstance(v, bool) or v is Ellipsis or _key(v) in f.consts:
        return True
    if isinstance(v, (str, bytes)):
        s = v if isinstance(v, str) else v.decode("latin-1")
        if len(s) < 2 or s in IMPLICIT or _known(s, f.idents):
            return True
        if f.folds or any(s in t or s.replace("%", "%%") in t for t in f.texts):
            return True  # folded, or a piece of a format string
        return _squeeze(s) in f.docs or _is_qualname(s, f)
    if isinstance(v, (int, float, complex)):
        # folded, a class body's __firstlineno__ (3.13+), or a number the compiler itself uses
        # (annotation formats, unpacking)
        return f.folds or v == f.class_line or v in (0, 1, 2)
    return True


def _same_value(a: Any, b: Any) -> bool:
    """Equal and of the same type (``1`` is not ``True``); UNKNOWN matches anything."""
    if a is UNKNOWN or b is UNKNOWN:
        return True
    if isinstance(a, tuple) and isinstance(b, tuple):
        return len(a) == len(b) and all(map(_same_value, a, b))
    return _key(a) == _key(b) and type(a) is type(b)


def _brief(v: Any) -> str:
    text = repr(v)
    return text if len(text) <= 80 else text[:77] + "..."


def against_values(src: SourceValues, functions: Iterable[Tuple[str, int, str, Defaults]],
                   constants: Dict[str, Any]) -> Check:
    """Live default arguments, ``(name, first line, label, values)``, and module-level values
    (name -> value; for a compiled pattern its text) against the literals in the source."""
    chk, known = Check("match"), src.defaults
    for name, line, label, live in functions:
        forms = known.get((name, line))
        if not forms:
            continue  # a function the source does not have: reported with its code object
        chk.compared += 1
        best: Optional[List[str]] = None
        for d in forms:
            bad = []
            if len(d.values) != len(live.values):
                bad.append(f"{len(live.values)} default value(s) in memory, {len(d.values)} in the file")
            else:
                bad += [f"{n}={_brief(m)} in memory, {_brief(f)} in the file"
                        for n, m, f in zip(d.names, live.values, d.values) if not _same_value(m, f)]
            for k in sorted(set(d.keywords) | set(live.keywords)):
                m, f = live.keywords.get(k, "<none>"), d.keywords.get(k, "<none>")
                if not _same_value(m, f):
                    bad.append(f"{k}={_brief(m)} in memory, {_brief(f)} in the file")
            if best is None or len(bad) < len(best):
                best = bad
        chk.diffs += [f"default of {label} (line {line}): {b}" for b in best or ()]
    for name, (want, line, rx) in sorted(src.constants.items()):
        have = constants.get(name, UNKNOWN)
        if have is UNKNOWN:
            continue
        chk.compared += 1
        if not _same_value(have, want):
            chk.diffs.append(f"{name}{' (pattern)' if rx else ''} (line {line}): "
                             f"{_brief(have)} in memory, {_brief(want)} in the file")
    if chk.diffs:
        chk.result = "differs"
    return chk


def _is_qualname(s: str, f: _Facts) -> bool:
    """``Class.method`` / ``f.<locals>.<lambda>`` constants (<= 3.10: MAKE_FUNCTION)."""
    known = f.file_idents or f.idents
    parts = s.split(".")
    return ((parts[-1] in f.idents or parts[-1].startswith("<"))
            and all(p in known or p.startswith("<") and p.endswith(">") for p in parts))


# --------------------------------------------------------------------- .pyc --
@dataclass
class Pyc:
    code: Code
    flags: int
    mtime: Optional[int]  # of the source it was compiled from; None: hash-based .pyc
    size: Optional[int]


def parse_pyc(data: bytes, version: Tuple[int, int], magic: Optional[int]) -> Pyc:
    if len(data) < 16 or magic is None or data[:4] != marshal_fmt.pyc_header(magic):
        raise marshal_fmt.MarshalError("not a .pyc of this Python version")
    flags, a, b = struct.unpack_from("<III", data, 4)
    obj, _used = marshal_fmt.loads(data[16:], version)
    if not isinstance(obj, Code):
        raise marshal_fmt.MarshalError("no code object")
    return Pyc(obj, flags, None if flags & 1 else a, None if flags & 1 else b)


def _shallow(c: Code) -> Dict[str, Any]:
    """Comparable content of a code object; nested code is compared on its own."""
    def strip(v):
        if isinstance(v, Code):
            return ("code", v.name, v.firstlineno)
        if isinstance(v, tuple):
            return tuple(strip(x) for x in v)
        if isinstance(v, (set, frozenset)):
            return ("set",) + tuple(sorted(repr(_key(x)) for x in v))
        if isinstance(v, marshal_fmt.Slice):
            return ("slice", strip(v.start), strip(v.stop), strip(v.step))
        return _key(v)

    return {"constants": strip(tuple(c.consts)), "names": tuple(c.names),
            "locals": _locals(c), "line table": bytes(c.linetable),
            "arguments": (c.argcount, c.posonlyargcount, c.kwonlyargcount)}


@dataclass
class Opcodes:
    """How the interpreter rewrites bytecode in memory (all empty up to 3.10)."""
    deopt: Dict[int, int] = field(default_factory=dict)  # specialised -> base
    caches: Dict[int, int] = field(default_factory=dict)  # base -> inline cache units
    instrumented: Dict[int, int] = field(default_factory=dict)  # INSTRUMENTED_X -> X
    opaque: frozenset = frozenset()  # hide the original: INSTRUMENTED_LINE / _INSTRUCTION, ENTER_EXECUTOR


def same_bytecode(memory: bytes, file: bytes, ops: Opcodes) -> Tuple[bool, bool]:
    """``(same, traced)``: bytecode as it runs against the ``.pyc``'s. The file's instructions
    set the pace, because an instrumented opcode does not tell how many cache units follow."""
    if len(memory) != len(file):
        return False, False
    if not ops.caches:
        return memory == file, False
    i, n, traced = 0, len(file) // 2, False
    while i < n:
        want, op = file[2 * i], memory[2 * i]
        op = ops.deopt.get(op, op)
        if op in ops.opaque:
            traced = True
        else:
            if op in ops.instrumented:
                op, traced = ops.instrumented[op], True
            if op != want or memory[2 * i + 1] != file[2 * i + 1]:
                return False, traced
        i += 1 + ops.caches.get(want, 0)
    return True, traced


def against_pyc(codes: Iterable[Code], pyc: Code, ops: Optional[Opcodes] = None) -> Check:
    """Code objects (``code`` = the bytes in memory) against the ``.pyc``'s, by name and line."""
    ops = ops or Opcodes()
    index: Dict[Tuple[str, int], List[Code]] = {}
    names: Dict[str, List[int]] = {}
    for x in pyc.walk():
        index.setdefault((x.name, x.firstlineno), []).append(x)
        names.setdefault(x.name, []).append(x.firstlineno)
    chk = Check("match")
    for c in codes:
        chk.compared += 1
        same = index.get((c.name, c.firstlineno))
        if not same:
            at = names.get(c.name)
            where = f"at line {', '.join(map(str, sorted(set(at))[:3]))}" if at and not c.name.startswith("<") else "not"
            chk.diffs.append(f"{_label(c)}: {where} in the .pyc")
            continue
        mine, best, seen = _shallow(c), None, False
        for x in same:
            theirs = _shallow(x)
            same, traced = same_bytecode(c.code, x.code, ops)
            seen = seen or traced
            diff = [k for k in mine if mine[k] != theirs[k]] + ([] if same else ["bytecode"])
            if best is None or len(diff) < len(best):
                best = diff
        chk.traced += seen
        if best:
            chk.diffs.append(f"{_label(c)}: other {', '.join(best)} than the .pyc")
    if chk.diffs:
        chk.result = "differs"
    return chk


def summary(what: str, chk: Check, unit: str = "code object(s)") -> str:
    more = f"; +{len(chk.diffs) - MAX_SHOWN} more" if len(chk.diffs) > MAX_SHOWN else ""
    return f"{what} differs in {len(chk.diffs)} of {chk.compared} {unit}: " + \
        "; ".join(chk.diffs[:MAX_SHOWN]) + more
