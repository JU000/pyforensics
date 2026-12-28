"""heapwalk: dict entry layouts (<=3.10 / 3.11+ unicode and split) and GC list traversal,
on synthetic memory laid out with the bundled offset tables."""

import struct

from pyforensics import code as pycode
from pyforensics import heapwalk, marshal_fmt, offset_tables, runtime
from pyforensics.memory import BytesReader, Mem
from pyforensics.version import PyVersion

D, K, V = 0x10000, 0x20000, 0x30000


def _rt(ver):
    offs, how = offset_tables.lookup(ver)
    assert offs is not None, how
    return runtime.RuntimeInfo(address=None, version=ver, free_threaded=False, method="t", offsets=offs)


def _dict(ma_keys, ma_values=0):
    return struct.pack("<QQQQQQ", 1, 0, 2, 0, ma_keys, ma_values)  # ma_keys @32, ma_values @40


def test_dict_310_combined_table():
    rt = _rt(PyVersion(3, 10, 22))
    size, n = 8, 2  # dk_size 8 -> 1-byte indices
    keys = struct.pack("<QQQQQ", 1, size, 0, 0, n) + bytes(size)
    keys += struct.pack("<QQQ", 0, 0xA1, 0xB1) + struct.pack("<QQQ", 0, 0xA2, 0xB2)
    mem = Mem(BytesReader({D: _dict(K), K: keys}))
    assert list(heapwalk.DictReader(mem, rt).items(D)) == [(0xA1, 0xB1), (0xA2, 0xB2)]


def test_dict_312_unicode_and_split():
    rt = _rt(PyVersion(3, 12, 3))
    lib, n = 3, 2  # 8 index bytes
    hdr = struct.pack("<QBBBBIQQ", 1, 3, lib, 1, 0, 0, 0, n)  # dk_kind=1 (unicode) at byte 10
    entries = struct.pack("<QQ", 0xA1, 0xB1) + struct.pack("<QQ", 0xA2, 0)  # deleted value skipped
    mem = Mem(BytesReader({D: _dict(K), K: hdr + bytes(1 << lib) + entries}))
    assert list(heapwalk.DictReader(mem, rt).items(D)) == [(0xA1, 0xB1)]
    # split table: kind 2, values come from ma_values
    split = struct.pack("<QBBBBIQQ", 1, 3, lib, 2, 0, 0, 0, n) + bytes(1 << lib)
    split += struct.pack("<QQ", 0xA1, 0) + struct.pack("<QQ", 0xA2, 0)
    mem = Mem(BytesReader({D: _dict(K, V), K: split, V: struct.pack("<QQ", 0xC1, 0xC2)}))
    assert list(heapwalk.DictReader(mem, rt).items(D)) == [(0xA1, 0xC1), (0xA2, 0xC2)]


def test_gc_walk_finalized_bit_and_cycle_safety():
    rt = _rt(PyVersion(3, 12, 3))
    interp = runtime.InterpreterInfo(address=0x40000, id=0)
    heads = dict(heapwalk.gc_list_heads(rt, interp))
    g0 = heads["gen0"]
    a, b = 0x50000, 0x50100
    image = bytearray(0x400)
    struct.pack_into("<QQ", image, g0 - 0x40000, a | 1, b)  # head -> a (flag bit masked)
    region = {0x40000: bytes(image),
              a: struct.pack("<QQ", b, g0 | 1),  # _gc_prev FINALIZED bit set
              b: struct.pack("<QQ", g0, a)}
    for name, h in heads.items():
        if name != "gen0":
            struct.pack_into("<QQ", image, h - 0x40000, h, h)  # empty lists
    region[0x40000] = bytes(image)
    objs = list(heapwalk.gc_objects(Mem(BytesReader(region)), rt, interp))
    assert [(o.address, o.finalized, o.generation) for o in objs] == [(a + 16, True, "gen0"), (b + 16, False, "gen0")]


def test_pyc_shaped_bytes_from_stdlib_is_import_residue():
    lib = marshal_fmt.Code(name="<module>", filename="/usr/lib/python3.14/re/_parser.py", code=b"\0\0")
    prefixes = ["/usr/lib/python3.14/"]
    assert pycode.is_import_residue(pycode.MarshalHit(0, "bytes-pyc", "freed", lib, 1, b""), prefixes)
    # a headerless marshal blob held in a bytes object stays reportable even with a stdlib filename
    assert not pycode.is_import_residue(pycode.MarshalHit(0, "bytes-object", "live", lib, 1, b""), prefixes)
