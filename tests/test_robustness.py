"""Hostile or corrupt memory must not hang or abort a plugin (found in code review, 2026-12-08)."""

import decimal
import struct
import time
import types

import pytest

from pyforensics import code as C
from pyforensics import lines, marshal_fmt as M, objects, offset_tables, values
from pyforensics.memory import BytesReader, Mem
from pyforensics.pesym import PeImage
from pyforensics.version import PyVersion

V312 = (3, 12)


def _z(s):
    b = s.encode()
    return b"z" + bytes([len(b)]) + b


def _code(consts: bytes, qualname: bytes = None, flag_ref: bool = True) -> bytes:
    """A minimal 3.11+ layout code object."""
    o = bytes([ord("c") | (0x80 if flag_ref else 0)])
    o += struct.pack("<iiiii", 0, 0, 0, 1, 0)
    o += b"s" + struct.pack("<i", 2) + b"\x00\x00"
    o += consts + b")\x00" + b")\x00" + b"s" + struct.pack("<i", 0)
    o += _z("f.py") + _z("m") + (qualname if qualname is not None else _z("m"))
    o += struct.pack("<i", 1) + b"s" + struct.pack("<i", 0) + b"s" + struct.pack("<i", 0)
    return o


# ------------------------------------------------------------------ marshal parser


def test_marshal_rejects_non_str_qualname():
    with pytest.raises(M.MarshalError):
        M.loads(_code(b")\x00", qualname=b"i" + struct.pack("<i", 7)), V312)


def test_marshal_walk_is_linear_on_shared_code():
    # level k: consts = (code k-1, back-reference to code k-1) -> 2**60 paths, 61 objects
    nref = [0]

    def lvl(k):
        my = nref[0]
        nref[0] += 1
        if k == 0:
            return _code(b")\x00"), my
        inner, iidx = lvl(k - 1)
        return _code(b")\x02" + inner + b"r" + struct.pack("<i", iidx)), my

    nref[0] = 0
    obj, _ = M.loads(lvl(60)[0], V312)
    t = time.time()
    assert sum(1 for _ in obj.walk()) == 61
    assert time.time() - t < 1


def test_marshal_caps_huge_long():
    nd = M.MAX_LONG_DIGITS + 1
    t = time.time()
    with pytest.raises(M.MarshalError):
        M.loads(b"l" + struct.pack("<i", nd) + b"\x01\x00" * nd, V312)
    assert time.time() - t < 1


def test_marshal_malformed_becomes_marshal_error():
    # 3.10 layout whose co_varnames is an int: tuple(5) raised TypeError out of the parser
    o = b"c" + struct.pack("<iiiiii", 0, 0, 0, 0, 1, 0)
    o += b"s" + struct.pack("<i", 2) + b"\x00\x00" + b")\x00" + b")\x00"
    o += b"i" + struct.pack("<i", 5) + b")\x00" + b")\x00"
    o += _z("f.py") + _z("m") + struct.pack("<i", 1) + b"s" + struct.pack("<i", 0)
    with pytest.raises(M.MarshalError):
        M.loads(o, (3, 10))


def test_marshal_writer_output_cap(monkeypatch):
    c = (1,)
    for _ in range(30):
        c = (c, c)  # 2**30 leaves when written without sharing
    monkeypatch.setattr(M, "MAX_OUTPUT", 1 << 16)
    with pytest.raises(M.MarshalError):
        M.Writer(V312).dump(c)


# ------------------------------------------------------------------ constant rebuild


def test_value_at_memoises_shared_constants():
    c = (1,)
    for _ in range(40):
        c = (c, c)
    heap = {}

    def reg(o):
        if id(o) in heap:
            return
        heap[id(o)] = o
        if isinstance(o, tuple):
            for x in o:
                reg(x)

    reg(c)
    ca = C.CodeAnalyzer.__new__(C.CodeAnalyzer)
    ca.singletons, ca.ob_type, ca._memo, ca._budget, ca._lost = {}, 8, {}, C.MAX_CONSTS, None
    ca.mem = types.SimpleNamespace(ptr=lambda a: a - 8, read=lambda a, n: b"\0" * n)
    ca.types = types.SimpleNamespace(name=lambda a: "tuple" if isinstance(heap[a], tuple) else "int")
    ca._tuple_items = lambda a, limit=0: [id(x) for x in heap[a]]
    ca.dec = types.SimpleNamespace(_long=lambda blk: "1")
    ca._f = lambda s, f: 0
    t = time.time()
    v = ca.value_at(id(c))
    assert time.time() - t < 1 and len(ca._memo) == 42  # 41 tuples + the int
    assert v[0] is v[1]


def _fake_heap_analyzer(heap):
    """CodeAnalyzer over fake objects: heap[addr] = (type name, refcnt, payload)."""
    ca = C.CodeAnalyzer.__new__(C.CodeAnalyzer)
    ca.singletons, ca.ob_type, ca._memo, ca._budget, ca._lost = {}, 8, {}, C.MAX_CONSTS, None
    ca.mem = types.SimpleNamespace(ptr=lambda a: a - 8 if a - 8 in heap else None,
                                   i64=lambda a: heap[a][1] if a in heap else None, read=lambda a, n: b"x" * n)
    ca.types = types.SimpleNamespace(name=lambda a: heap[a][0] if a in heap else None)
    ca._tuple_items = lambda a, limit=0: list(heap[a][2])
    ca.dec = types.SimpleNamespace(decode_str=lambda a, head, limit: heap[a][2])
    return ca


def test_partial_rebuild_of_freed_tuple():
    # a freed consts tuple on the tuple free list (<= 3.13): refcnt 0, ob_item[0] = next free tuple
    heap = {0x10000: ("tuple", 0, [0x20000, 0x30000, 0x40000]),   # freed consts tuple
            0x20000: ("tuple", 0, [0, 0]),                         # next free tuple (the link)
            0x30000: ("weird", 1, None),                           # slot reused by another object
            0x40000: ("str", 0, "https://paste.pyfir.invalid/")}   # freed but intact
    ca = _fake_heap_analyzer(heap)
    with pytest.raises(M.MarshalError):  # strict (live code): any unreadable constant fails
        ca.value_at(0x10000)
    ca._memo, ca._lost = {}, []
    assert ca.value_at(0x10000) == (C.LOST, C.LOST, "https://paste.pyfir.invalid/")
    assert len(ca._lost) == 2 and "free-list link" in ca._lost[0]
    # a live tuple (refcnt > 0) keeps item 0 even if it is a tuple
    heap[0x50000] = ("tuple", 3, [0x20000])
    assert ca.value_at(0x50000) == ((C.LOST, C.LOST),)


def test_partial_rebuild_sanitizes_reused_fields():
    ca = C.CodeAnalyzer.__new__(C.CodeAnalyzer)
    ca._lost, ca._f = [], lambda s, f: 0  # a 3.11+ layout (co_qualname present)
    # 3.11+ method: kinds lost (empty), a name slot and the line table reused by other objects
    c = M.Code(argcount=1, code=b"\x97\x00", names=(7, "x"), localsplusnames=("self",), localspluskinds=b"",
               filename="<agent-tool>", name="f", qualname="f", linetable="not bytes")
    ca._sanitize(c)
    C._check_types(c)  # now consistent enough to marshal and load
    assert c.names == (C.LOST, "x") and c.linetable == b""
    assert c.localsplusnames == ("self",) and c.localspluskinds == bytes([C.CO_FAST_LOCAL])
    # kinds readable but names cut short: names padded to the kinds
    c = M.Code(argcount=2, code=b"\x97\x00", localsplusnames=("a",), localspluskinds=b"\x26\x26",
               name="g", qualname="g")
    ca._sanitize(c)
    C._check_types(c)
    assert c.localsplusnames == ("a", C.LOST)
    # kinds from a reused block that mark fewer locals than arguments
    c = M.Code(argcount=2, code=b"\x97\x00", localsplusnames=("a", "b"), localspluskinds=b"\x00\x40",
               name="h", qualname="h")
    ca._sanitize(c)
    C._check_types(c)
    assert c.localspluskinds == bytes([C.CO_FAST_LOCAL]) * 2
    # co_qualname pointer of a freed object now pointing at None: still a 3.11+ object
    c = M.Code(argcount=1, code=b"\x97\x00", localsplusnames=(), localspluskinds=b"", name="k", qualname=None)
    ca._sanitize(c)
    C._check_types(c)
    assert c.qualname == C.LOST and c.localsplusnames == (C.LOST,)



def test_partial_rebuild_fills_local_slots_from_inline_count():
    """Freed code whose names / kinds objects were replaced by shorter ones: the slot count
    inside the code object (co_nlocalsplus, <= 3.10 co_nlocals) sizes the locals, so the
    bytecode's LOAD_FAST / STORE_FAST operands stay in range (seen in ir_win: dis IndexError)."""
    ca = C.CodeAnalyzer.__new__(C.CodeAnalyzer)
    ca._lost, ca._f = [], lambda s, f: 0
    c = M.Code(argcount=1, code=b"\x97\x00", localsplusnames=("self", "name"), localspluskinds=b"\x26\x20",
               name="with_name", qualname="PurePath.with_name")
    ca._sanitize(c, nlocalsplus=5)
    C._check_types(c)
    assert c.localsplusnames == ("self", "name", C.LOST, C.LOST, C.LOST)
    assert c.localspluskinds == b"\x26\x20" + bytes([C.CO_FAST_LOCAL]) * 3
    assert any("slots 2..4 of 5" in x for x in ca._lost)
    # an implausible count (overwritten field) is ignored
    c = M.Code(argcount=0, code=b"\x97\x00", localsplusnames=("a",), localspluskinds=b"\x20", name="j", qualname="j")
    ca._sanitize(c, nlocalsplus=1 << 20)
    assert c.localsplusnames == ("a",)
    # <= 3.10 layout: co_varnames padded to co_nlocals
    ca._lost, ca._f = [], lambda s, f: None
    c = M.Code(argcount=1, nlocals=3, code=b"d\x00S\x00", varnames=("x",), name="k")
    ca._sanitize(c)
    assert c.varnames == ("x", C.LOST, C.LOST)

def test_partial_rebuild_without_bytecode():
    # <= 3.10: co_code is a separate bytes object; in a freed code object it may be freed
    # (type pointer gone) or reused as another object
    heap = {0x50000: ("str", 1, "reused"), 0x60000: ("bytes", 1, None)}
    ca = _fake_heap_analyzer(heap)
    ca._f = lambda s, f: 0
    for target in (0x50000, 0x70000):  # reused as a str; freed (no type)
        ca.mem.ptr = lambda a, t=target: t
        ca._lost = None
        with pytest.raises(M.MarshalError):  # live code: the dump fails
            C._check_types(M.Code(code=ca._bytecode_field(0x1000), name="f"))
        ca._lost = []
        assert ca._bytecode_field(0x1000) == b""
        assert ca._lost[0].startswith(C.BYTECODE_LOST)
    # the .pyc keeps constants and names (CPython 3.8-3.14 load and dis empty bytecode)
    c = M.Code(code=b"", consts=("https://beacon.pyfir.invalid/",), names=("urlopen",), name="<module>",
               filename="t", varnames=(), linetable=b"")
    with pytest.raises(M.MarshalError):
        C._check_types(c)  # live code: rejected
    C._check_types(c, empty_code_ok=True)
    back, _ = M.loads(M.dumps(c, (3, 10)), (3, 10))
    assert back.code == b"" and back.consts == c.consts and back.names == c.names


def test_overwritten_bytecode_that_overruns_its_caches():
    # 3.11+: CPython writes an instruction's inline cache counters without a bounds check when
    # it loads a code object; freed bytecode overwritten by other data (ir_win: a zip archive)
    # ended in an instruction needing 9 cache entries with 6 left -> marshal.loads segfaulted
    caches = {82: 9, 100: 1}
    assert C.caches_fit(bytes([100, 0, 0, 0, 83, 0]), caches)
    assert not C.caches_fit(bytes([1, 0]) * 3 + bytes([82, 0]) + bytes(12), caches)
    assert not C.caches_fit(bytes([100, 0]), caches)
    ca = _fake_heap_analyzer({})
    ca.caches = caches
    ca.bytecode = lambda addr: bytes([82, 0]) + bytes(6)
    ca._lost = None
    with pytest.raises(M.MarshalError):  # live code: the dump fails
        ca._bytecode_field(0x1000)
    ca._lost = []
    assert ca._bytecode_field(0x1000) == b"" and ca._lost[0].startswith(C.BYTECODE_LOST)


def _mkstr(o, s, kind):
    u = o.fields["unicode_object"]
    st = (kind << u["state_kind_shift"]) | (1 << u["state_compact_bit"])
    hdr = bytearray(u["compactobject_size"])
    struct.pack_into("<q", hdr, u["length"], len(s))
    struct.pack_into("<I", hdr, u["state"], st)
    enc = {1: "latin-1", 2: "utf-16-le", 4: "utf-32-le"}[kind]
    return bytes(hdr) + s.encode(enc, "surrogatepass") + bytes(kind)


@pytest.mark.parametrize("s,kind", [("/tmp/caf\udce9.py", 2), ("/tmp/caf\udce9\U0001F600.py", 4)])
def test_decode_str_keeps_lone_surrogates(s, kind):
    o, _ = offset_tables.lookup(PyVersion(3, 12, 3))
    mem = Mem(BytesReader({0x10000: _mkstr(o, s, kind).ljust(256, b"\0")}))
    dec = objects.Decoder(mem, types.SimpleNamespace(offsets=o), None)
    assert dec.decode_str(0x10000, mem.read(0x10000, 64), 1 << 20) == s


def test_decode_str_empty():
    # the static empty str (e.g. a code object's co_qualname / a constant ''): a zero-length
    # read must not count as unreadable memory (Windows ir_win: 8 dump-failed .pyc)
    o, _ = offset_tables.lookup(PyVersion(3, 12, 3))
    class VolLike(BytesReader):  # VolLayerReader answers None to a zero-length read
        def read(self, addr, size):
            return None if size <= 0 else super().read(addr, size)

    mem = Mem(VolLike({0x10000: _mkstr(o, "", 1).ljust(64, b"\0")}))
    dec = objects.Decoder(mem, types.SimpleNamespace(offsets=o), None)
    assert dec.decode_str(0x10000, mem.read(0x10000, 64), 1 << 20) == ""


# ------------------------------------------------------------------ value rendering


def test_render_self_referencing_cell():
    o, _ = offset_tables.lookup(PyVersion(3, 12, 3))
    cell_t, cell = 0x500000, 0x10000
    ob_ref, ob_type = o.fields["cell_object"]["ob_ref"], o.fields["pyobject"]["ob_type"]
    buf = bytearray(64)
    struct.pack_into("<q", buf, 0, 1)
    struct.pack_into("<Q", buf, ob_type, cell_t)
    struct.pack_into("<Q", buf, ob_ref, cell)  # c.cell_contents = c
    vr = values.ValueReader.__new__(values.ValueReader)
    vr.mem = Mem(BytesReader({cell: bytes(buf)}))
    vr.o, vr.tag, vr.singletons, vr.ob_type = o, 0, {}, ob_type
    vr.types = types.SimpleNamespace(name=lambda t: "cell" if t == cell_t else None, is_type_object=lambda p: False)
    assert vr.render(cell, 2) == "<cell …>"  # the inner reference is shown as a cycle


@pytest.mark.parametrize("ver", [PyVersion(3, 8, 20), PyVersion(3, 12, 3), PyVersion(3, 14, 10)])
def test_render_function_defaults(ver):
    # def upload(data, url="http://c2.invalid/", retries=None): ... -> defaults live in the
    # function object (func_defaults), not in the code object a .pyc is rebuilt from
    o, _ = offset_tables.lookup(ver)
    fo, tu, ob_type = o.fields["function_object"], o.fields["tuple_object"], o.fields["pyobject"]["ob_type"]
    T = {0x500000: "function", 0x510000: "tuple", 0x520000: "str"}
    fn, bare, tup, qn, url, none = 0x10000, 0x11000, 0x20000, 0x30000, 0x31000, 0x40000
    strs = {qn: "upload", url: "http://c2.invalid/"}

    def obj(t, **fields):
        buf = bytearray(256)
        struct.pack_into("<q", buf, 0, 1)
        struct.pack_into("<Q", buf, ob_type, t)
        for off, val in fields.values():
            struct.pack_into("<Q", buf, off, val)
        return bytes(buf)

    mem = {fn: obj(0x500000, q=(fo["func_qualname"], qn), d=(fo["func_defaults"], tup)),
           bare: obj(0x500000, q=(fo["func_qualname"], qn)),  # no defaults: func_defaults is NULL
           tup: obj(0x510000, n=(tu["ob_size"], 2), a=(tu["ob_item"], url), b=(tu["ob_item"] + 8, none)),
           qn: obj(0x520000), url: obj(0x520000)}
    vr = values.ValueReader.__new__(values.ValueReader)
    vr.mem = Mem(BytesReader(mem))
    vr.o, vr.tag, vr.singletons, vr.ob_type = o, 0, {none: "None"}, ob_type
    vr.types = types.SimpleNamespace(name=lambda t: T.get(t), is_type_object=lambda p: False)
    vr.dec = types.SimpleNamespace(str_at=lambda p, limit: strs.get(p), preview=lambda *a: None)
    assert vr.render(fn, 1) == "<function upload defaults=('http://c2.invalid/', None)>"
    assert vr.render(fn, 0) == "<function upload>"  # depth 0: name only
    assert vr.function_defaults(fn) == " defaults=('http://c2.invalid/', None)"  # objects' suffix
    assert vr.render(bare, 2) == "<function upload>" and vr.function_defaults(bare) == ""


# ------------------------------------------------------------------ line tables / PE names


def test_line_table_varint_run_is_cheap():
    t = time.time()
    val, i = lines._varint(b"\x7f" * (1 << 20) + b"\x01", 0)
    assert i == (1 << 20) + 1 and time.time() - t < 2


def test_cstring_strict_needs_the_nul():
    base = 0x3000_0000
    mem = Mem(BytesReader({base: b"\0" * 0xFF6 + b"_PyRuntime"}))  # page ends inside the name
    assert mem.cstring(base + 0xFF6) == b"_PyRuntime"  # lenient: as far as readable
    assert mem.cstring(base + 0xFF6, strict=True) is None


def test_pe_cut_off_name_does_not_replace_export():
    from test_windows import BASE, build_pe

    img = bytearray(build_pe())
    # add a second name "_PyRuntime_Initialize" whose string crosses into an unmapped page
    exp = 0x2000
    n = struct.unpack_from("<I", img, exp + 24)[0]
    a_funcs, a_names, a_ords = struct.unpack_from("<III", img, exp + 28)
    name_rva = 0x3FF6  # "_PyRuntime" fits in page 3, "_Initialize\0" would be in page 4
    struct.pack_into("<II", img, exp + 20, n + 1, n + 1)
    struct.pack_into("<I", img, a_names + 4 * n, name_rva)
    struct.pack_into("<H", img, a_ords + 2 * n, n)
    struct.pack_into("<I", img, a_funcs + 4 * n, 0x1234)
    img[name_rva:name_rva + 10] = b"_PyRuntime"
    pages = {BASE + o: bytes(img[o:o + 0x1000]) for o in range(0, len(img), 0x1000) if o != 0x4000}
    pe = PeImage(Mem(BytesReader(pages)), BASE)
    assert pe.lookup("_PyRuntime") == BASE + 0x9000


def test_complex_and_slice_constants():
    """complex constants (all versions) and 3.14+ folded slice constants are rebuilt;
    before 3.14 a slice cannot be a marshalled constant."""
    import marshal
    import struct as st

    from pyforensics.version import PyVersion

    T_COMPLEX, T_SLICE, T_STR = 0x100, 0x200, 0x300
    ptrs = {0x1000 + 8: T_COMPLEX, 0x2000 + 8: T_SLICE, 0x3000 + 8: T_STR,
            0x2000 + 16: 0x3000, 0x2000 + 24: 0x9000, 0x2000 + 32: 0x9000}
    raw = {0x1000 + 16: st.pack("<dd", 1.5, -2.0)}
    ca = C.CodeAnalyzer.__new__(C.CodeAnalyzer)
    ca.singletons, ca.ob_type, ca._memo, ca._budget, ca._lost = {0x9000: None}, 8, {}, C.MAX_CONSTS, None
    ca.mem = types.SimpleNamespace(ptr=ptrs.get, read=lambda a, n: raw.get(a, b"s" * n))
    ca.types = types.SimpleNamespace(name={T_COMPLEX: "complex", T_SLICE: "slice", T_STR: "str"}.get)
    ca.dec = types.SimpleNamespace(decode_str=lambda a, head, limit: "k")
    offs = {("complex_object", "cval"): 16, ("slice_object", "start"): 16, ("slice_object", "stop"): 24,
            ("slice_object", "step"): 32}
    ca._f = lambda s, f: offs.get((s, f))
    ca.rt = types.SimpleNamespace(version=PyVersion(3, 14, 0))
    z = ca.value_at(0x1000)
    assert z == complex(1.5, -2.0)
    assert marshal.loads(M.dumps(z, (3, 13))) == z  # CPython reads it back
    s = ca.value_at(0x2000)
    assert s == M.Slice("k", None, None)
    assert M.loads(M.dumps(s, (3, 14)), (3, 14))[0] == s
    ca._memo, ca.rt = {}, types.SimpleNamespace(version=PyVersion(3, 13, 0))
    with pytest.raises(M.MarshalError):
        ca.value_at(0x2000)


def test_render_max_text():
    """objects / stack --max-text: how much of a str / bytes value is shown (0 = all)."""
    seen = []
    vr = values.ValueReader.__new__(values.ValueReader)
    vr.dec = types.SimpleNamespace(str_at=lambda p, limit: seen.append(limit) or "x" * min(limit, 500))
    assert vr._render(0x1000, "str", 1, set()) == repr("x" * values.MAX_TEXT)
    for asked, used in ((50, 50), (0, values.MAX_TEXT_CAP)):
        vr.max_text = values.text_limit(asked)
        vr._render(0x1000, "str", 1, set())
        assert seen[-1] == used


# ------------------------------------------------ closures, deque, StringIO, BytesIO

ALL_VERSIONS = [PyVersion(3, 8, 20), PyVersion(3, 9, 25), PyVersion(3, 10, 22), PyVersion(3, 11, 14),
                PyVersion(3, 12, 3), PyVersion(3, 13, 18), PyVersion(3, 14, 10), PyVersion(3, 15, 2)]


class _World:
    """Objects at made-up addresses, laid out by the version's offset table."""

    def __init__(self, ver):
        self.o, _ = offset_tables.lookup(ver)
        self.F, self.ob_type = self.o.fields, self.o.fields["pyobject"]["ob_type"]
        self.types, self.strs, self.mem, self.next = {}, {}, {}, 0x100000

    def raw(self, data):
        a = self.next
        self.mem[a] = bytes(data)
        self.next += (len(data) + 0xFFF) & ~0xFFF
        return a

    def obj(self, tn, fields=(), size=256):
        buf = bytearray(size)
        struct.pack_into("<q", buf, 0, 1)
        t = next((k for k, v in self.types.items() if v == tn), None)
        if t is None:
            t = 0x500000 + 0x1000 * len(self.types)
            self.types[t] = tn
        struct.pack_into("<Q", buf, self.ob_type, t)
        for off, fmt, val in fields:
            struct.pack_into("<" + fmt, buf, off, val)
        return self.raw(buf)

    def str_(self, s):
        a = self.obj("str")
        self.strs[a] = s
        return a

    def tuple_(self, *items):
        t = self.F["tuple_object"]
        return self.obj("tuple", [(t["ob_size"], "q", len(items))]
                        + [(t["ob_item"] + 8 * i, "Q", x) for i, x in enumerate(items)])

    def list_(self, *items):
        f = self.F["list_object"]
        return self.obj("list", [(f["ob_size"], "q", len(items)),
                                 (f["ob_item"], "Q", self.raw(struct.pack(f"<{len(items)}Q", *items) + b"\0"))])

    def reader(self):
        vr = values.ValueReader.__new__(values.ValueReader)
        vr.mem, vr.o, vr.tag, vr.singletons, vr.ob_type = Mem(BytesReader(self.mem)), self.o, 0, {}, self.ob_type
        vr.types = types.SimpleNamespace(name=self.types.get, is_type_object=lambda p: False)
        vr.dec = types.SimpleNamespace(
            str_at=lambda p, limit: self.strs.get(p),
            preview=lambda p, tn, *a: repr(self.strs[p]) if p in self.strs else None)
        vr.max_text = 200
        return vr


@pytest.mark.parametrize("ver", ALL_VERSIONS)
def test_deque(ver):
    w = _World(ver)
    d = w.F["deque_object"]
    items = [w.str_(f"s{i}") for i in range(70)]  # starts at index 60 of a block: spans three

    def blk(vals, right):
        return w.raw(bytes(d["block_data"]) + struct.pack("<64Q", *vals) + struct.pack("<Q", right))

    b3 = blk(items[68:] + [0xDEAD] * 62, 0)
    b1 = blk([0xDEAD] * 60 + items[:4], blk(items[4:68], b3))

    def dq(n, li, ri, maxlen=-1):
        return w.obj("collections.deque", [(d["ob_size"], "q", n), (d["leftblock"], "Q", b1), (d["rightblock"], "Q", b3),
                                           (d["leftindex"], "q", li), (d["rightindex"], "q", ri), (d["maxlen"], "q", maxlen)])

    ok, bad_ri, bad_max, bad_li = dq(70, 60, 1), dq(70, 60, 5), dq(70, 60, 1, 9), dq(70, 99, 1)
    vr = w.reader()
    assert vr.deque_items(ok) == items
    assert vr.render(ok, 1).startswith("deque(['s0', 's1',") and vr.render(ok, 1).endswith("len=70)")
    assert vr.render(ok, 0) == f"<deque {ok:#x} len=70>"
    for p in (bad_ri, bad_max, bad_li):  # a link of the layout does not hold: no items, no guess
        assert vr.deque_items(p) is None and vr.render(p, 1) == f"<collections.deque object {p:#x}>"
    w.types.pop(next(t for t, n in w.types.items() if n == "collections.deque"))
    nameless = w.reader()  # the type's name is paged out: recognised by layout, marked as a guess
    assert nameless.render(ok, 0) == f"<deque? {ok:#x} len=70>"
    assert not nameless.maybe_deque(bad_ri) and "object" in nameless.render(bad_ri, 0)


@pytest.mark.parametrize("ver", ALL_VERSIONS)
def test_stringio_both_states(ver):
    w = _World(ver)
    s = w.F["stringio_object"]
    text = "dm|joon|\ud55c\uae00 FAKE-88213"
    if "accu_large" in s:
        acc = [(s["accu_large"], "Q", w.list_(w.str_(text[:6]))), (s["accu_small"], "Q", w.list_(w.str_(text[6:])))]
    else:
        ws = [(s["writer_data"], "Q", w.raw(text.encode("utf-16-le"))), (s["writer_kind"], "i", 2),
              (s["writer_pos"], "q", len(text))]
        if "writer" in s:
            acc = [(s["writer"] + off, f, v) for off, f, v in ws]
        else:
            buf = bytearray(128)
            for off, f, v in ws:
                struct.pack_into("<" + f, buf, off, v)
            acc = [(s["writer_ptr"], "Q", w.raw(buf))]
    a = w.obj("_io.StringIO", acc + [(s["state"], "i", s["state_accumulating"])])
    r = w.obj("_io.StringIO", [(s["buf"], "Q", w.raw(text.encode("utf-32-le"))), (s["string_size"], "q", len(text)),
                               (s["state"], "i", 1)])
    gone = w.obj("_io.StringIO", [(s["buf"], "Q", 0x7000_0000), (s["string_size"], "q", 9), (s["state"], "i", 1)])
    vr = w.reader()
    assert vr.render(a, 1) == vr.render(r, 1) == f"StringIO({text!r})"
    assert vr.render(gone, 1) == f"<_io.StringIO object {gone:#x}>"


@pytest.mark.parametrize("ver", ALL_VERSIONS)
def test_bytesio(ver):
    w = _World(ver)
    f, b = w.F["bytesio_object"], w.F["bytes_object"]
    data = b"stage-FAKE\0tail"
    buf = w.obj("bytes", [(b["ob_size"], "q", 40), (b["ob_sval"], f"{len(data)}s", data)])
    p = w.obj("_io.BytesIO", [(f["buf"], "Q", buf), (f["string_size"], "q", len(data))])
    assert w.reader().render(p, 1) == f"BytesIO({data!r})"  # not the over-allocated rest of the buffer


@pytest.mark.parametrize("ver", ALL_VERSIONS)
def test_function_closure(ver):
    # def wrap(fn): seen = [...]; def inner(): ... seen, fn ... -> state only the cells hold
    w = _World(ver)
    co, fo, cell = w.F["code_object"], w.F["function_object"], w.F["cell_object"]["ob_ref"]
    if "freevars" in co:
        cf = [(co["freevars"], "Q", w.tuple_(w.str_("relay"), w.str_("me")))]
    else:
        kinds = w.obj("bytes", [(w.F["bytes_object"]["ob_sval"], "3s", bytes([co["fast_local"], co["fast_free"], co["fast_free"]]))])
        cf = [(co["localsplusnames"], "Q", w.tuple_(w.str_("x"), w.str_("relay"), w.str_("me"))),
              (co["localspluskinds"], "Q", kinds)]
    code = w.obj("code", cf, 512)
    fn_addr = w.next + 4 * 0x1000  # the function comes after 4 more objects; the second cell refers to it
    cells = [w.obj("cell", [(cell, "Q", w.str_("c2.invalid"))]), w.obj("cell", [(cell, "Q", fn_addr)])]
    tup = w.tuple_(*cells)
    assert w.next == fn_addr
    fn = w.obj("function", [(fo["func_qualname"], "Q", 0),
                            (fo["func_code"], "Q", code), (fo["func_closure"], "Q", tup)])
    vr = w.reader()
    assert [n for n, _ in vr.closure(fn)] == ["relay", "me"]
    out = vr.function_closure(fn)
    assert out.startswith(" closure={relay='c2.invalid', me=") and out.endswith("}")  # cyclic, but ends


@pytest.mark.parametrize("ver", ALL_VERSIONS)
def test_decimal(ver):
    w = _World(ver)
    f = w.F["decimal_object"]

    def dec(value, **wrong):
        """The object libmpdec makes for ``value``; ``wrong`` replaces single fields."""
        sign, digits, exp = decimal.Decimal(value).as_tuple()
        c, words = int("".join(map(str, digits)) or 0), []
        while c or not words:
            c, word = divmod(c, 10 ** f["word_digits"])
            words.append(word)
        special = {"F": "flag_inf", "n": "flag_nan", "N": "flag_snan"}
        v = {"flags": sign * f["flag_neg"] | (f[special[exp]] if exp in special else 0),
             "exp": 0 if exp in special else exp, "digits": len(digits), "len": len(words) if digits else 0,
             "alloc": max(4, len(words)), **wrong}
        return w.obj("decimal.Decimal", [(f["flags"], "B", v["flags"])]
                     + [(f[k], "q", v[k]) for k in ("exp", "digits", "len", "alloc")]
                     + [(f["data"], "Q", w.raw(struct.pack(f"<{len(words)}Q", *words)))])

    good = ("250000.00", "0", "-0.00", "1E+30", "-1.5E-400", "12345678901234567890.123", "1" + "0" * 38, "NaN",
            "-sNaN12", "-Infinity")
    ps = [dec(v) for v in good]
    long, bad = dec("7" * 300), [dec("250000.00", digits=9), dec("250000.00", len=9), dec("1", exp=1 << 62)]
    vr = w.reader()
    for v, p in zip(good, ps):
        assert vr.render(p, 0) == repr(decimal.Decimal(v))
    assert vr.render(long, 0) == f"Decimal('{'7' * 200}'…)"
    for p in bad:  # the fields contradict each other: no guess
        assert vr.render(p, 0) == f"<decimal.Decimal object {p:#x}>"
