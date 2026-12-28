"""Module code against the file cache (python.modules --verify)."""

import importlib.util
import marshal
import struct
import sys
from types import SimpleNamespace

import pytest

from pyforensics import code as pycode
from pyforensics import filecache_linux, filecache_win, filecheck, lines, marshal_fmt, modules
from pyforensics.filecheck import CachedFile, SourceTree, against_pyc, against_source

VER = sys.version_info[:2]
MAGIC = struct.unpack("<H", importlib.util.MAGIC_NUMBER[:2])[0]
TABLE = "linetable310" if VER == (3, 10) else "lnotab" if VER < (3, 10) else "locations"

CLEAN = '''"""Chunk hashing."""
from __future__ import annotations
import hashlib
import os.path as osp

LIMIT = 4 * 1024


def digest(data: bytes, *, algo="sha256") -> str:
    """Hash one
    chunk."""
    h = hashlib.new(algo)
    h.update(data)
    return h.hexdigest()


class Store:
    kind = "disk"

    def __init__(self, root):
        self.__root = root

    def verify(self, name, want):
        if digest(self._load(name)) != want:
            raise ValueError(f"bad chunk {name!r} in {self.kind}: %d" % 7)
        return True

    def _load(self, name):
        with open(osp.join(self.__root, name), "rb") as f:
            return b"".join(x for x in iter(lambda: f.read(LIMIT), b""))


def small(items):
    return [i for i in items if i < 10]
'''


def tree(src):
    obj, _ = marshal_fmt.loads(marshal.dumps(compile(src, "/app/chunkhash.py", "exec", dont_inherit=True)), VER)
    return obj


def span(c):
    return lines.line_set(TABLE, c.linetable, c.firstlineno)


def check(mem_src, file_src):
    return against_source(tree(mem_src).walk(), SourceTree(file_src.encode()), span)


# ------------------------------------------------------------------ source --
def test_same_source_matches():
    r = check(CLEAN, CLEAN)
    assert (r.result, r.diffs) == ("match", []) and r.compared > 8


@pytest.mark.parametrize("old, new, expect", [
    ("    h = hashlib.new(algo)\n", "    exec(algo); h = hashlib.new(algo)\n", "names not in the file: exec"),
    ("    kind = \"disk\"\n", "    kind = \"exfil.invalid\"\n", "constants not in the file: 'exfil.invalid'"),
    ("        if digest(self._load(name)) != want:\n", "        if want is None:\n", "missing in memory: _load, digest"),
    ("i < 10", "i < 99", "constants not in the file: 99"),
    ("def small(items):\n", "def _rekey(b):\n", "_rekey (line 33): not in the file"),
    ("LIMIT = 4 * 1024\n", "LIMIT = 4 * 1024\n\n\n", "defined at line"),
])
def test_changes_are_reported(old, new, expect):
    assert old in CLEAN
    r = check(CLEAN.replace(old, new), CLEAN)
    assert r.result == "differs"
    assert any(expect in d for d in r.diffs), r.diffs


def test_longer_function_is_reported_by_its_lines():
    # the extra statement only uses names and constants the function already has
    r = check(CLEAN.replace("    return h.hexdigest()\n", "    h.update(data)\n    return h.hexdigest()\n"), CLEAN)
    assert any("digest (line 9): lines 9-15, in the file 9-14" in d for d in r.diffs), r.diffs


@pytest.mark.parametrize("old, new", [
    ("        if digest(self._load(name))", "        return True\n        if digest(self._load(name))"),
    ("    h.update(data)\n    return h.hexdigest()", "    return h.hexdigest()\n    h.update(data)"),
])
def test_disabled_statements_are_reported(old, new):
    """Same names, same constants: only the lines without code give it away. The rest of the
    file keeps its lines, so the changed function is compared alone."""
    assert old in CLEAN
    mem = tree(CLEAN.replace(old, new))
    code = [c for c in mem.walk() if c.name == ("verify" if "digest(self" in old else "digest")]
    # shift the inserted line away, as an in-place patch would
    r = against_source(code, SourceTree(CLEAN.encode()),
                       lambda c: {n - (n > 25 and "digest(self" in old) for n in span(c)})
    assert len(r.diffs) == 1 and "no code for line" in r.diffs[0], r.diffs


def test_unreachable_statements_are_not_required():
    src = ("def f(a):\n    while True:\n        if a():\n            return b(a)\n    gone(a)\n"
           "def g(a):\n    if a:\n        return h(a)\n    else:\n        raise i(a)\n    gone(a)\n"
           "def k(a):\n    try:\n        return h(a)\n    except E:\n        return j(a)\n    gone(a)\n"
           "def m(a):\n    with h(a):\n        return n(a)\n    kept(a)\n"
           "def p(a):\n    assert False\n    return a(p)\n")
    assert check(src, src).result == "match"


def test_operator_change_is_only_seen_by_the_pyc():
    changed = CLEAN.replace("!= want", "== want")
    assert check(changed, CLEAN).result == "match"  # documented limit of the source comparison
    r = against_pyc(tree(changed).walk(), tree(CLEAN))
    assert len(r.diffs) == 1 and "verify" in r.diffs[0] and "bytecode" in r.diffs[0]


def test_dead_branches_and_assertions_are_not_required():
    src = "def f(a):\n    if __debug__:\n        gone(a)\n    if 0:\n        never(a)\n    assert check(a)\n    return a\n"
    mem, _ = marshal_fmt.loads(marshal.dumps(compile(src, "x.py", "exec", optimize=2)), VER)
    assert against_source(mem.walk(), SourceTree(src.encode()), span).result == "match"


@pytest.mark.skipif(VER < (3, 10), reason="match statement")
def test_pattern_lengths_are_not_foreign_constants():
    src = ("def f(x):\n    match x:\n        case {'a': 1, 'b': 2, 'c': y}:\n            return y\n"
           "        case [_, _, _, _, *rest]:\n            return rest\n")
    assert check(src, src).result == "match"


def test_import_level_comes_from_the_dots():
    assert check("from ...a.b import c\n", "from ...a.b import c\n").result == "match"
    assert check("from ....a.b import c\n", "from ...a.b import c\n").result == "differs"


def test_float_is_not_int():
    assert check("def f():\n    return (7.0, 'ab')\n", "def f():\n    return (7, 'ab')\n").result == "differs"


def test_lazy_import_is_readable_by_an_older_parser():
    src = "lazy import json\nlazy from os import path\ndef f():\n    return json, path\n"
    t = SourceTree(src.encode())
    assert t.find("f", 3)


def test_broken_source_raises():
    with pytest.raises((SyntaxError, ValueError)):
        SourceTree(b"def f(:\n")
    with pytest.raises((SyntaxError, ValueError)):
        SourceTree(b"x = 1\0\0\0")


def test_old_layout_locals_count_as_names():
    c = marshal_fmt.Code(name="f", firstlineno=1, varnames=("a", "tmp"), names=("g",))
    assert against_source([c], SourceTree(b"def f(a):\n    tmp = g(a)\n    return tmp\n")).result == "match"


# -------------------------------------------------------------------- .pyc --
def pyc_bytes(src, mtime=1000, size=None, flags=0):
    code = marshal.dumps(compile(src, "/app/chunkhash.py", "exec", dont_inherit=True))
    return struct.pack("<H", MAGIC) + b"\r\n" + struct.pack("<III", flags, mtime, len(src) if size is None else size) + code


def test_parse_pyc():
    p = filecheck.parse_pyc(pyc_bytes(CLEAN), VER, MAGIC)
    assert (p.mtime, p.size) == (1000, len(CLEAN))
    assert filecheck.parse_pyc(pyc_bytes(CLEAN, flags=1), VER, MAGIC).mtime is None
    # pages behind the end of the file (Windows: length unknown) do not matter
    assert filecheck.parse_pyc(pyc_bytes(CLEAN) + bytes(5000), VER, MAGIC).size == len(CLEAN)
    for bad in (b"", b"\0" * 64, pyc_bytes(CLEAN)[:200]):
        with pytest.raises(marshal_fmt.MarshalError):
            filecheck.parse_pyc(bad, VER, MAGIC)


def test_pyc_reports_unknown_function():
    r = against_pyc(tree(CLEAN + "\ndef _rekey(b):\n    return b\n").walk(), tree(CLEAN))
    assert any("_rekey" in d and "not in the .pyc" in d for d in r.diffs)


# ------------------------------------------------------------- page cache --
def test_read_pages():
    f = CachedFile("/a.py", size=5000)
    filecache_linux.read_pages(f, [(1, b"b" * 4096), (0, b"a" * 4096), (9, b"x" * 4096)])
    assert (f.state, f.pages, f.data) == ("cached", "2/2", b"a" * 4096 + b"b" * 904)
    f = CachedFile("/a.py", size=5000)
    filecache_linux.read_pages(f, [(1, b"b" * 4096)])
    assert (f.state, f.pages, f.data) == ("partial", "1/2", None)
    f = CachedFile("/a.py", size=5000)
    filecache_linux.read_pages(f, [])
    assert f.state == "not cached"
    f = CachedFile("/__init__.py", size=0)
    filecache_linux.read_pages(f, [])
    assert (f.state, f.data) == ("cached", b"")


class Ptr(int):
    def __new__(cls, target):
        p = int.__new__(cls, target.vol.offset if target is not None else 0)
        p.target = target
        return p

    def dereference(self):
        return self.target


class Node:
    """A dentry together with its inode."""
    count = 0x1000

    def __init__(self, name="", data=None, link=None, link_lost=False, children=(), negative=False):
        Node.count += 0x100
        self.vol = SimpleNamespace(offset=Node.count)
        self.name, self.parent, self.children = name, None, list(children)
        for c in self.children:
            c.parent = self
        self.d_name = SimpleNamespace(name_as_str=lambda: name)
        when = SimpleNamespace(timestamp=lambda: 50.0)
        target = SimpleNamespace(vol=SimpleNamespace(offset=1), cast=lambda *a, **k: link)
        inode = SimpleNamespace(
            vol=self.vol, is_link=link is not None, is_reg=data is not None, i_size=len(data or link or ""),
            i_link=Ptr(None) if link_lost else Ptr(target), has_member=lambda m: True,
            get_contents=lambda: [(0, data)] if data else [],
            get_modification_time=lambda: when, get_change_time=lambda: when)
        self.d_inode = Ptr(None if negative else inode)

    d_parent = property(lambda self: Ptr(self.parent or self))

    def is_root(self):
        return self.parent is None

    def get_subdirs(self):
        return iter(self.children)


def process():
    app = Node("app", children=[
        Node("mod.py", data=b"x = 1\n"), Node("gone.py", negative=True),
        Node("up", link="../data/other.py"), Node("abs", link="/data/other.py"), Node("loop", link="loop"),
        Node("lost", link="x" * 70, link_lost=True)])
    mount_point = Node("data")
    root = Node(children=[app, mount_point])
    volume = Node(children=[Node("other.py", data=b"y = 2\n"), Node("back", link="../app/mod.py")])

    def mount(at, tree_root, parent=None, point=None):
        m = SimpleNamespace(mnt=SimpleNamespace(vol=SimpleNamespace(offset=at), mnt_root=Ptr(tree_root)),
                            vol=SimpleNamespace(offset=at - 0x20), has_parent=lambda: parent is not None)
        m.get_mnt_parent = lambda: Ptr(parent)
        m.get_mnt_mountpoint = lambda: Ptr(point)
        return m

    first = mount(0x90000, root)
    second = mount(0xA0000, volume, first, mount_point)
    task = SimpleNamespace(
        fs=SimpleNamespace(root=SimpleNamespace(mnt=0x90000, dentry=Ptr(root)),
                           pwd=SimpleNamespace(mnt=0x90000, dentry=Ptr(app))),
        nsproxy=SimpleNamespace(mnt_ns=SimpleNamespace(get_mount_points=lambda: [first, second])))
    return filecache_linux.ProcessFiles(task)


@pytest.mark.parametrize("path, state, data", [
    ("/app/mod.py", "cached", b"x = 1\n"),
    ("mod.py", "cached", b"x = 1\n"),  # relative: the working directory
    ("/data/other.py", "cached", b"y = 2\n"),  # on another mount
    ("/app/up", "cached", b"y = 2\n"),
    ("/app/abs", "cached", b"y = 2\n"),
    ("/data/back", "cached", b"x = 1\n"),  # .. out of the mounted file system
    ("/../../app/./mod.py", "cached", b"x = 1\n"),
    ("/app/gone.py", "absent", None),
    ("/app/nothing.py", "unknown", None),
    ("/app/loop", "unknown", None),
    ("/app", "unknown", None),  # a directory
])
def test_path_lookup(path, state, data):
    f = process().read(path)
    assert (f.state, f.data) == (state, data)


def test_unreadable_link_is_named():
    f = process().read("/app/lost/lib/os.py")
    assert (f.state, f.broken_link) == ("unknown", "/app/lost")


def test_windows_pages():
    page = lambda b: b.ljust(4096, b"\0")  # noqa: E731
    f = CachedFile("C:\\a.py")
    filecache_win.assemble(f, {0: b"a" * 4096, 1: page(b"b")}, 4097)
    assert (f.state, f.data) == ("cached", b"a" * 4096 + b"b")
    f = CachedFile("C:\\a.py")
    filecache_win.assemble(f, {0: b"a" * 4096, 1: page(b"b")}, None)  # length unknown: padding ends it
    assert (f.state, f.data, f.size) == ("cached", b"a" * 4096 + b"b", None)
    f = CachedFile("C:\\a.py")
    filecache_win.assemble(f, {0: b"a" * 4096, 5: b"c" * 4096}, None)  # may go on after the gap
    assert (f.state, f.data) == ("partial", None)
    f = CachedFile("C:\\a.pyc")
    filecache_win.assemble(f, {0: b"a" * 4096, 1: b"b" * 4096}, None)
    assert (f.state, len(f.data)) == ("cached", 8192)
    f = CachedFile("C:\\a.py", "not cached")
    filecache_win.assemble(f, {}, None)
    assert f.state == "not cached"


# ------------------------------------------------------------ whole module --
def verifier(mem_src, files):
    codes = list(tree(mem_src).walk())
    ca = SimpleNamespace(value_at=lambda a: codes[a], magic=MAGIC)
    v = modules.FileVerifier.__new__(modules.FileVerifier)
    v.pairs = {}
    v.ca, v.ops, v.version, v.table = ca, filecheck.Opcodes(), VER, TABLE
    v.reader = SimpleNamespace(read=lambda p: files.get(p) or CachedFile(p))
    v.lib, v.prefix, v.stdlib = f"/lib/python{VER[0]}.{VER[1]}/", "/usr", ()
    v.by_file = {"/app/chunkhash.py": list(range(len(codes)))}
    v._values = lambda *a: []  # live objects: see test_values_*
    e = modules.ModuleEntry("chunkhash", 1, kind="source", file="/app/chunkhash.py", cached="/app/chunkhash.pyc")
    return v, e


def cached(path, data, **kw):
    return CachedFile(path, "cached", data, len(data), **kw)


PY, PYC = "/app/chunkhash.py", "/app/chunkhash.pyc"


def test_verify_match():
    v, e = verifier(CLEAN, {PY: cached(PY, CLEAN.encode(), mtime=1000.5), PYC: cached(PYC, pyc_bytes(CLEAN))})
    assert v.verify(e).startswith("py:match(") and " pyc:match(" in v.verify(e) and e.notes == []


def test_verify_file_put_back():
    bad = CLEAN + "\n\ndef _rekey(b):\n    return exec(b)\n"
    v, e = verifier(bad, {PY: cached(PY, CLEAN.encode(), mtime=5.0, changed=200.0),
                          PYC: CachedFile(PYC, "absent")})
    assert v.verify(e).endswith("pyc:absent") and v.verify(e).startswith("py:differs(")
    text = "; ".join(e.notes)
    assert "_rekey (line 37): not in the file" in text
    assert "modified 1970-01-01 00:00:05 UTC, inode changed 1970-01-01 00:03:20 UTC" in text


def test_verify_poisoned_pyc():
    """Clean source, .pyc with another module body whose header claims that source."""
    bad = CLEAN.replace("import os.path as osp\n", "import os.path as osp; osp.os.system('x')\n")
    files = {PY: cached(PY, CLEAN.encode(), mtime=1000.0), PYC: cached(PYC, pyc_bytes(bad, size=len(CLEAN)))}
    v, e = verifier(CLEAN, files)
    v.by_file = {}  # the module body is gone after the import
    assert v.verify(e) == "py:no code in memory pyc:no code in memory"
    assert len(e.notes) == 1 and ".pyc vs. the cached .py" in e.notes[0] and "system" in e.notes[0]


def test_verify_stale_pyc_is_named_not_compared():
    files = {PY: cached(PY, CLEAN.encode(), mtime=2000.0), PYC: cached(PYC, pyc_bytes(CLEAN))}
    v, e = verifier(CLEAN, files)
    v.verify(e)
    assert e.notes == [f"the .pyc was compiled from another version of the .py (size {len(CLEAN)}, now {len(CLEAN)})"]


def test_verify_without_files():
    v, e = verifier(CLEAN, {PY: CachedFile(PY, "partial", pages="1/3"), PYC: CachedFile(PYC, "not cached")})
    assert v.verify(e) == "py:partial 1/3 pyc:not cached" and e.notes == []
    assert v.verify(modules.ModuleEntry("sys", 1, kind="builtin")) == "-"


def test_verify_deleted_source():
    v, e = verifier(CLEAN, {PY: CachedFile(PY, "absent")})
    assert v.verify(e) == "py:absent pyc:not found" and e.notes == ["the source file no longer exists"]


def test_verify_cut_pyc_of_unknown_length():
    f = CachedFile(PYC, "cached", pyc_bytes(CLEAN)[:300], None, pages="1/?")
    v, e = verifier(CLEAN, {PYC: f})
    assert v.verify(e) == "py:not found pyc:partial 1/?"


def test_verify_survives_hostile_source():
    deep = b"x = " + b"-" * 3000 + b"1\ndef f():\n    return " + b"+".join([b"a"] * 4000) + b"\n"
    v, e = verifier(CLEAN, {PY: cached(PY, deep)})
    assert v.verify(e).startswith(("py:", "not compared"))
    v, e = verifier(CLEAN, {PY: cached(PY, b"def f():\n  return 1\n")})
    v._verify = lambda e: (_ for _ in ()).throw(RecursionError())
    assert v.verify(e) == "not compared (RecursionError)"


def test_huge_file_is_not_read():
    f = CachedFile("/a.py", size=1 << 30)
    filecache_linux.read_pages(f, [(0, b"a" * 4096)])
    assert (f.state, f.data) == ("too large", None)


def test_prefix_link_follows_the_mapped_image():
    link = "/opt/py"
    real = cached("/usr/lib/x", b"z")
    lib = f"/lib/python{VER[0]}.{VER[1]}/"
    v, _ = verifier(CLEAN, {link + lib + "os.py": CachedFile("", broken_link=link), "/usr" + lib + "os.py": real,
                            "/srv/lost/a.py": CachedFile("", broken_link="/srv/lost")})
    v.stdlib = (link + lib,)
    assert v._read(link + lib + "os.py") is real
    assert v._read("/srv/lost/a.py").state == "unknown"  # not the interpreter's prefix


OPS = filecheck.Opcodes({5: 4}, {4: 2}, {240: 4, 241: 7}, frozenset({254}))


@pytest.mark.parametrize("memory, same, traced", [
    ([4, 1, 0, 0, 0, 0, 7, 2], True, False),
    ([5, 1, 9, 9, 254, 3, 7, 2], True, False),  # specialised, live caches (that look like opcodes)
    ([240, 1, 9, 9, 9, 9, 241, 2], True, True),
    ([254, 1, 9, 9, 9, 9, 7, 2], True, True),  # original opcode hidden
    ([4, 3, 0, 0, 0, 0, 7, 2], False, False),  # other operand
    ([4, 1, 0, 0, 0, 0, 8, 2], False, False),
    ([240, 1, 9, 9, 9, 9, 240, 2], False, True),  # instrumented form of another instruction
    ([4, 1, 0, 0, 0, 0], False, False),
])
def test_same_bytecode(memory, same, traced):
    assert filecheck.same_bytecode(bytes(memory), bytes([4, 1, 0, 0, 0, 0, 7, 2]), OPS) == (same, traced)


def test_running_code_matches_its_pyc():
    """Really specialised and really traced bytecode of this interpreter."""
    import ctypes
    if VER < (3, 12) or sys.implementation.name != "cpython":
        pytest.skip("instrumented bytecode exists from 3.12 on")
    ns = {}
    src = "def f(n):\n    t = 0\n    for i in range(n):\n        t += i * 2\n    return str(t)\n"
    exec(compile(src, "x.py", "exec"), ns)
    f = ns["f"]
    sys.settrace(lambda *a: None)
    try:
        f(100)
        code = f.__code__
        at = id(code) + type(code).__basicsize__
        raw = ctypes.string_at(at, len(code.co_code))
        if raw[:1] == b"\0" or len(raw) != len(code.co_code):
            pytest.skip("layout")
    finally:
        sys.settrace(None)
    table = pycode._opcode_tables()[f"{VER[0]}.{VER[1]}"]
    deopt = _table("opcode_deopt")
    ops = filecheck.Opcodes(deopt, _table("opcode_caches"), {int(k): v for k, v in table["instrumented"].items()},
                            frozenset(table["opaque"]))
    assert filecheck.same_bytecode(raw, code.co_code, ops) == (True, True)
    changed = bytearray(raw)
    changed[-1] ^= 1
    assert filecheck.same_bytecode(bytes(changed), code.co_code, ops)[0] is False


def _table(name):
    import glob
    import json
    import os
    here = os.path.join(os.path.dirname(pycode.__file__), "offsets")
    path = glob.glob(os.path.join(here, f"{VER[0]}.{VER[1]}.*.json"))[0]
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    stack = [data]
    while stack:
        d = stack.pop()
        if name in d:
            return {int(k): v for k, v in d[name].items()}
        stack += [v for v in d.values() if isinstance(v, dict)]
    raise KeyError(name)


def test_mangled_name_of_a_class_with_underscores():
    src = "class __proxy__:\n    def f(self):\n        return self.__cast()\n"
    assert check(src, src).result == "match"


# ---------------------------------------------------------------- values --
VALUES = """import re
FEE = '1000-2200-0001'
LIMIT: int = 5
DENY = re.compile(r'\\b(exec)\\b')
CACHE = None
COUNT = 0
TWICE = 1
TWICE = 2
TABLE = {'a': 1}
SIZE = 4 * 1024
def pay(job, fee='1000-2200-0001', bps=35, *, dry=False, sink=print):
    global COUNT
    COUNT = 1
    FEE = 'local'
class C:
    LIMIT = 9
"""


def source_values(src=VALUES):
    t = SourceTree(src.encode())
    return filecheck.SourceValues(t.defaults(), t.constants())


def test_values_taken_from_the_source():
    v = source_values()
    # not: None (filled in later), rebound, global, mutable or computed names, local names
    assert {k: x[0] for k, x in v.constants.items()} == {"FEE": "1000-2200-0001", "LIMIT": 5, "DENY": r"\b(exec)\b"}
    d, = v.defaults[("pay", 11)]
    assert d.values == ("1000-2200-0001", 35) and d.names == ("fee", "bps")
    assert d.keywords == {"dry": False, "sink": filecheck.UNKNOWN}
    assert source_values("from x import *\nA = 1\n").constants == {}
    assert source_values("A = 1\nglobals()['A'] = 2\n").constants == {}


def test_values_differences():
    D, v = filecheck.Defaults, source_values()
    good = D(("1000-2200-0001", 35), {"dry": False, "sink": filecheck.UNKNOWN})
    same = {"FEE": "1000-2200-0001", "LIMIT": 5, "DENY": r"\b(exec)\b"}
    r = filecheck.against_values(v, [("pay", 11, "pay", good), ("other", 3, "other", D())], same)
    assert (r.result, r.compared) == ("match", 4)
    r = filecheck.against_values(v, [("pay", 11, "pay", D(("4417-9025-6630", 35), {"dry": 0}))],
                                 {"FEE": "9", "LIMIT": True, "DENY": filecheck.UNKNOWN})
    assert r.diffs[0] == "default of pay (line 11): fee='4417-9025-6630' in memory, '1000-2200-0001' in the file"
    assert r.diffs[1].startswith("default of pay (line 11): dry=0 in memory, False")  # 0 is not False
    assert [d.split(" ")[0] for d in r.diffs[2:]] == ["FEE", "LIMIT"]
    r = filecheck.against_values(v, [("pay", 11, "pay", D())], {})
    assert "0 default value(s) in memory, 2 in the file" in r.diffs[0]
