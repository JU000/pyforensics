"""python.code helpers: bytecode de-specialisation, tags, marshal-origin linking."""

import struct
import sys
import types

import pytest

from pyforensics import code as pycode
from pyforensics import marshal_fmt
from pyforensics.memory import BytesReader, Mem


def test_deopt_restores_base_opcodes_and_zeroes_caches():
    # opcode 200 is a specialised form of 100, which has 2 inline cache units
    raw = bytes([200, 7, 0xAA, 0xBB, 0xCC, 0xDD, 50, 1])
    out = pycode.deopt(raw, {200: 100}, {100: 2})
    assert out == bytes([100, 7, 0, 0, 0, 0, 50, 1])


def test_tags():
    c = pycode.CodeInfo(0x1000, "live", "f", None, "<string>", 1, 0, 0, None)
    assert pycode.CodeAnalyzer.tags(c) == ["unattached", "synthetic-filename"]
    c.reach.add("function")
    assert pycode.CodeAnalyzer.tags(c) == ["synthetic-filename"]
    frozen = pycode.CodeInfo(0x2000, "live", "f", None, "<frozen os>", 1, 0, 0, None, in_image=True)
    assert pycode.CodeAnalyzer.tags(frozen) == []
    freed = pycode.CodeInfo(0x3000, "freed", "f", None, "/x.py", 1, 0, 0, None)
    assert pycode.CodeAnalyzer.tags(freed) == ["freed"]


def test_marshal_origin_and_import_residue():
    inner = marshal_fmt.Code(name="beacon", filename="/tmp/stage.py", firstlineno=3, code=b"\0\0")
    outer = marshal_fmt.Code(name="<module>", filename="/tmp/stage.py", firstlineno=1, code=b"\0\0",
                             consts=(inner,))
    hit = pycode.MarshalHit(0x10, "raw-marshal", "raw", outer, 10, b"")
    live = pycode.CodeInfo(0x5000, "live", "beacon", None, "/tmp/stage.py", 3, 0, 0, None, reach={"function"})
    pycode.tag_marshal_origin([live], [hit])
    assert live.tags == ["marshal-origin"]
    lib = marshal_fmt.Code(name="<module>", filename="/usr/lib/python3.14/struct.py", code=b"\0\0")
    residue = pycode.MarshalHit(0x20, "raw-marshal", "raw", lib, 10, b"")
    prefixes = ["/usr/lib/python3.14/"]
    assert pycode.is_import_residue(residue, prefixes) and not pycode.is_import_residue(hit, prefixes)


def test_operand_extent_matches_dis():
    """The generated opcode table (tools/gen_opcodes.py) reads the running version's
    bytecode the way dis does: largest co_consts / co_names index + 1."""
    import dis
    import sys

    from pyforensics.version import PyVersion

    def f(a):
        x = a.attr.other + g("text", 7, 2.5)  # noqa: F821 - compiled, never called
        return super().m(x, k=a.z)

    co = f.__code__
    table = pycode.opcode_table(PyVersion(*sys.version_info[:3]))
    assert table is not None
    nconst = nname = 0
    for ins in dis.get_instructions(co):
        if ins.opcode in table["hasconst"]:
            nconst = max(nconst, co.co_consts.index(ins.argval) + 1 if ins.argval in co.co_consts else 0)
        elif ins.opcode in table["hasname"] and ins.argval in co.co_names:
            nname = max(nname, co.co_names.index(ins.argval) + 1)
    assert pycode.operand_extent(co.co_code, table, {}) == (nconst, nname)
    assert nconst >= 2 and nname >= 4


def test_partial_rebuild_pads_consts_and_names():
    from pyforensics import marshal_fmt as M

    ca = pycode.CodeAnalyzer.__new__(pycode.CodeAnalyzer)
    ca._lost, ca._f = [], lambda s, f: 0
    c = M.Code(argcount=0, code=b"\x97\x00", consts=(), names=("a",), localsplusnames=(), localspluskinds=b"",
               name="Request", qualname="Request")
    ca._sanitize(c, None, (3, 2))
    assert c.consts == (pycode.LOST,) * 3 and c.names == ("a", pycode.LOST)
    pycode._check_types(c)


@pytest.mark.parametrize("args", ["", "host, port=443"])
@pytest.mark.parametrize("kind", ["bytes", "bytearray"])
def test_marshal_in_bytes_and_bytearray_objects(kind, args):
    """A marshalled function in a ``bytes`` or ``bytearray`` is found whatever its argument count."""
    import marshal

    co = compile(f"def beacon({args}): return 'http://c2.invalid/'", "/tmp/s.py", "exec").co_consts
    blob = marshal.dumps(next(c for c in co if hasattr(c, "co_code")))
    T_BYTES, T_BYTEARRAY, obj, buf = 0x7000_0000_1000, 0x7000_0000_2000, 0x7000_0001_0000, 0x7000_0002_0000
    q = lambda *v: struct.pack(f"<{len(v)}Q", *v)  # noqa: E731
    if kind == "bytes":
        buf = obj + 32
        seg = {obj: q(1, T_BYTES, len(blob), 0) + blob + b"\0"}
    else:
        seg = {obj: q(1, T_BYTEARRAY, len(blob), len(blob) + 1, buf, buf, 0), buf: blob + b"\0"}
    reader = BytesReader(seg)
    reader.find_all = lambda pat, lo, hi: [lo + i for i in range(0, hi - lo) if seg[lo][i:i + len(pat)] == pat]
    ca = pycode.CodeAnalyzer.__new__(pycode.CodeAnalyzer)
    ca.mem, ca.ob_type, ca.magic = Mem(reader), 8, None
    ca.t_bytes, ca.t_bytearray = T_BYTES, T_BYTEARRAY
    ca.ranges = [(a, a + len(d)) for a, d in seg.items()]
    ca.rt = types.SimpleNamespace(version=types.SimpleNamespace(major=sys.version_info[0], minor=sys.version_info[1]))
    off = {("bytes_object", "ob_size"): 16, ("bytes_object", "ob_sval"): 32,
           ("bytearray_object", "ob_size"): 16, ("bytearray_object", "ob_start"): 40}
    ca._f = lambda s, f: off.get((s, f))
    hits = ca.marshal_hits()
    assert [(h.address, h.source, h.state, h.code.name) for h in hits] == [(buf, f"{kind}-object", "live", "beacon")]
    assert not pycode.is_import_residue(hits[0], ["/tmp/"])
