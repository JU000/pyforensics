"""Synthetic pymalloc pool + PEP 768 residue detection."""

import dataclasses
import struct

from pyforensics import offset_tables, pymalloc, remotedebug, runtime
from pyforensics.memory import BytesReader, Mem
from pyforensics.version import PyVersion

POOL = 0x7F00_0000_0000
PS = 16384
LAY = pymalloc.PoolLayout(PS, 48, 16, 512, 0, 8, 32, 36, 40, 44)  # 3.10+ table values


def make_pool(szidx, nextoffset, freeblock=0, count=1):
    bs = (szidx + 1) * 16
    hdr = struct.pack("<I4xQQQIIII", count, freeblock, 0, 0, 3, szidx, nextoffset, PS - bs)
    return bytearray(hdr.ljust(PS, b"\0"))


def test_pool_header_validation():
    raw = make_pool(31, 48 + 512 * 3, freeblock=POOL + 48 + 512)
    pool = pymalloc.parse_pool_header(bytes(raw[:48]), POOL, LAY)
    assert pool and pool.block_size == 512 and pool.nblocks == 31
    assert pymalloc.parse_pool_header(bytes(raw[:48]), POOL, dataclasses.replace(LAY, pool_size=4096)) is None  # wrong pool size
    bad = make_pool(40, 48 + 512)
    assert pymalloc.parse_pool_header(bytes(bad[:48]), POOL, LAY) is None


def test_freed_path_copy_detected_and_restored():
    path = b"/tmp/inj_deadbeef.py"
    raw = make_pool(31, 48 + 512 * 3, freeblock=POOL + 48 + 512, count=1)
    blk = 48 + 512  # second block: freed copy
    raw[blk : blk + 512] = (struct.pack("<Q", 0) + path[8:]).ljust(512, b"\0")
    raw[48 : 48 + 512] = (b"\x11" * 8 + b"used block, not free").ljust(512, b"\x22")
    mem = Mem(BytesReader({POOL: bytes(raw)}))
    offs, _ = offset_tables.lookup(PyVersion(3, 14, 10))
    rt = runtime.RuntimeInfo(address=None, version=PyVersion(3, 14, 10), free_threaded=False, method="t",
                             offsets=offs)
    found = list(remotedebug.freed_copy_findings(mem, [(POOL, POOL + PS)], rt, [path]))
    assert len(found) == 1
    assert found[0].value == path.decode() and found[0].address == POOL + blk
    unknown = list(remotedebug.freed_copy_findings(mem, [(POOL, POOL + PS)], rt, []))
    assert unknown[0].value == "????????" + path[8:].decode()


def test_remnant_signature_rejects_noise():
    assert remotedebug.path_copy_remnant(b"\0" * 8 + b"hello world, no path" + b"\0" * 484) is None
    assert remotedebug.path_copy_remnant(b"\0" * 8 + b"_x.py\0" + b"\x01" + b"\0" * 497) is None
    assert remotedebug.path_copy_remnant(b"\0" * 8 + b"_x.py" + b"\0" * 499) == b"_x.py"
