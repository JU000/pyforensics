"""python.freed helpers: GC header candidates and the float free-list fallback."""

import struct

from pyforensics import freed, offset_tables, runtime
from pyforensics.memory import BytesReader, Mem
from pyforensics.version import PyVersion

from test_pymalloc_remotedebug import LAY, POOL, make_pool


def _rt(ver):
    offs, how = offset_tables.lookup(ver)
    assert offs is not None, how
    return runtime.RuntimeInfo(address=None, version=ver, free_threaded=False, method="t", offsets=offs)


def test_header_offsets_from_tables():
    assert freed.header_offsets(_rt(PyVersion(3, 10, 22))) == [0, 16]
    assert freed.header_offsets(_rt(PyVersion(3, 12, 3))) == [0, 16, 32]


def test_float_freelist_link_recovered():
    rt = _rt(PyVersion(3, 12, 3))
    raw = make_pool(1, 48 + 32 * 4, count=3)  # 32-byte blocks (PyFloatObject is 24 bytes)
    b0, b1 = 48, 48 + 32
    # block 0 on the float free list: refcnt 0, ob_type -> block 1, ob_fval intact
    raw[b0 : b0 + 32] = struct.pack("<QQd", 0, POOL + b1, 59302.00012).ljust(32, b"\0")
    # block 1: live-looking refcount, so not a dead free-list entry
    raw[b1 : b1 + 32] = struct.pack("<QQd", 1, POOL + b0, 1.5).ljust(32, b"\0")
    mem = Mem(BytesReader({POOL: bytes(raw)}))
    link = freed._FloatFreeListLink(mem, rt, 8, LAY)
    assert link.value(bytes(raw[b0 : b0 + 32]), "used") == 59302.00012
    assert link.value(bytes(raw[b1 : b1 + 32]), "used") is None
    # a link into the middle of a block is rejected
    bad = struct.pack("<QQd", 0, POOL + b1 + 8, 2.0).ljust(32, b"\0")
    assert link.value(bad, "free") is None
