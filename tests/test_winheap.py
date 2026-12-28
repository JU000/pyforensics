"""Large str/bytes in the Windows NT heap: back-end blocks (encoded, checksummed headers),
LFH blocks (clear UnusedBytes), freed objects by structure or by an intact type pointer."""

import struct

from pyforensics import objects, offset_tables, runtime, winheap
from pyforensics.memory import BytesReader, Mem
from pyforensics.version import PyVersion

SEG = 0x0000_0173_E612_0000
FIRST = SEG + 0x70
STR_T, BYTES_T = 0x7FFA_0000_1000, 0x7FFA_0000_2000
ASCII = 4 | 32 | 64  # kind 1, compact, ascii (state byte)
ENC = bytes(8) + bytes.fromhex("a88f3f21b1930000")
LAY = winheap.EntryLayout(size=8, flags=10, tag=11, unused=15)


def _rt():
    offs, how = offset_tables.lookup(PyVersion(3, 12, 10), platform="windows")
    assert offs is not None, how
    return runtime.RuntimeInfo(address=None, version=PyVersion(3, 12, 10), free_threaded=False,
                               method="t", offsets=offs, platform="windows")


def _str_obj(text: bytes, w0: int, w1: int) -> bytes:
    return struct.pack("<QQqqI", w0, w1, len(text), -1, ASCII).ljust(40, b"\0") + text + b"\0"


def _bytes_obj(data: bytes, w0: int, w1: int) -> bytes:
    return struct.pack("<QQqq", w0, w1, len(data), -1) + data + b"\0"


def _bsz(n: int) -> int:
    """Back-end block size for an n-byte request (16-byte header, 8 bytes borrowed from the next)."""
    return max(32, (n + 8 + 15) & ~15)


def _hdr8(size: int, busy: bool, unused: int, encode: bool = True) -> bytes:
    """Bytes 8-15 of a _HEAP_ENTRY, encoded (or plain, as the heap leaves merged headers)."""
    units = size // 16
    flags = 1 if busy else 0
    raw = struct.pack("<HBBHBB", units, flags, (units & 0xFF) ^ (units >> 8) ^ flags, 0, 0, unused)
    return bytes(a ^ b for a, b in zip(raw, ENC[8:])) if encode else raw


def _heap():
    buf = bytearray(0x8000)
    pos = [FIRST - SEG]
    out = {}

    def block(obj: bytes, busy: bool, size=None, unused=None):
        p, size = pos[0], size or _bsz(len(obj))
        buf[p + 8:p + 16] = _hdr8(size, busy, size - len(obj) if unused is None else unused)
        buf[p + 16:p + 16 + len(obj)] = obj
        pos[0] += size
        return SEG + p + 16

    out["live"] = block(_str_obj(b"# LIVE " + b"x" * 600, 1, STR_T), True)
    # freed: the free-list LIST_ENTRY overwrites ob_refcnt / ob_type
    out["fstr"] = block(_str_obj(b"# FREED " + b"y" * 700, SEG + 0x100, SEG + 0x200), False)
    out["fbytes"] = block(_bytes_obj(b"B" * 800, SEG + 0x300, SEG + 0x400), False)
    bad = bytearray(_str_obj(b"z" * 600, SEG + 0x500, SEG + 0x600))
    bad[-1] = 0x41  # no NUL terminator -> not a str
    block(bytes(bad), False)
    # a free block that absorbed a freed str block: the inner header still decodes
    inner = _str_obj(b"# MERGED " + b"m" * 650, SEG + 0x700, SEG + 0x800)
    outer = bytearray(0x400 + _bsz(len(inner)))
    outer[0x400 - 16 + 8:0x400] = _hdr8(_bsz(len(inner)), True, _bsz(len(inner)) - len(inner))
    outer[0x400:0x400 + len(inner)] = inner
    p_outer = block(bytes(outer[16:]), False, size=len(outer))
    out["merged"] = p_outer - 16 + 0x400
    # merged in the same free: plain old header, type pointer still intact
    inner = _str_obj(b"# PLAIN " + b"p" * 650, 0, STR_T)
    outer = bytearray(0x200 + _bsz(len(inner)))
    outer[0x200 - 16 + 8:0x200] = _hdr8(_bsz(len(inner)), True, _bsz(len(inner)) - len(inner), encode=False)
    outer[0x200:0x200 + len(inner)] = inner
    out["merged_plain"] = block(bytes(outer[16:]), False, size=len(outer)) - 16 + 0x200
    # a freed bytes object whose block was merged with the next one: the next old header
    # sits exactly where the object's own block ended
    fb = _bytes_obj(b"M" * 700, SEG + 0x900, SEG + 0xA00)
    own = _bsz(len(fb))
    big = bytearray(own + 0x300)
    big[16:16 + len(fb)] = fb
    big[own + 8:own + 16] = _hdr8(0x300, False, 0, encode=False)
    out["merged_bytes"] = block(bytes(big[16:]), False, size=len(big))
    # an LFH run inside a busy back-end block: clear UnusedBytes, 0x80 = free
    run = bytearray(0x800)
    lfree = _str_obj(b"# LFH FREED " + b"f" * 560, 0, STR_T)
    run[0x100 + 15] = 0x80  # run[0:16] is the back-end header; LFH blocks follow its user header
    run[0x110:0x110 + len(lfree)] = lfree
    llive = _str_obj(b"# LFH LIVE " + b"l" * 560, 1, STR_T)
    run[0x500 + 15] = 0x80 | ((-len(llive)) % 16)
    run[0x510:0x510 + len(llive)] = llive
    p_run = block(bytes(run[16:]), True, size=len(run), unused=0) - 16
    out["lfh_free"], out["lfh_live"] = p_run + 0x110, p_run + 0x510
    last = SEG + pos[0] + 0x40
    buf[pos[0] + 8:pos[0] + 16] = _hdr8(0x40, False, 0)  # last free block
    heap = winheap.NtHeap(SEG, ENC, [(FIRST, last)], [(SEG, last)], [], LAY)
    return bytes(buf), heap, out


def _scanner(mem, heap):
    rt = _rt()
    res = objects.TypeResolver(mem, rt)
    res.by_addr = {STR_T: "str", BYTES_T: "bytes"}
    return winheap.NtHeapScanner(mem, rt, [heap], res)


def test_decode_checksum():
    raw = bytes(8) + _hdr8(0x240, True, 0x17)
    h = winheap.decode(winheap.NtHeap(SEG, ENC, [], [], [], LAY), raw)
    assert (h.size, h.busy, h.unused) == (0x240, True, 0x17)
    broken = bytearray(raw)
    broken[11] ^= 1  # SmallTagIndex no longer the XOR of Size and Flags
    assert winheap.decode(winheap.NtHeap(SEG, ENC, [], [], [], LAY), bytes(broken)) is None


def test_walk_follows_blocks():
    buf, heap, out = _heap()
    mem = Mem(BytesReader({SEG: buf}))
    starts = [p + 16 for p, _ in winheap.walk(mem, heap)]
    for k in ("live", "fstr", "fbytes"):
        assert out[k] in starts
    assert out["lfh_free"] not in starts  # inside a busy back-end block


def test_scan_live_freed_coalesced_lfh():
    buf, heap, out = _heap()
    mem = Mem(BytesReader({SEG: buf}))
    found = {o.address: o for o in _scanner(mem, heap).scan({"live", "free"})}
    assert found[out["live"]].state == "live" and found[out["live"]].heap == "ntheap"
    assert found[out["fstr"]].state == "free" and "# FREED" in found[out["fstr"]].preview
    assert found[out["fbytes"]].type_name == "bytes" and found[out["fbytes"]].heap == "ntheap"
    assert found[out["merged"]].heap == "ntheap/coalesced" and "# MERGED" in found[out["merged"]].preview
    assert found[out["lfh_free"]].state == "free" and found[out["lfh_free"]].heap == "ntheap/lfh"
    assert found[out["lfh_live"]].state == "live" and found[out["lfh_live"]].heap == "ntheap/lfh"
    assert found[out["merged_plain"]].heap == "ntheap/coalesced" and "# PLAIN" in found[out["merged_plain"]].preview
    assert found[out["merged_bytes"]].type_name == "bytes" and "MMMM" in found[out["merged_bytes"]].preview
    assert all("z" * 50 not in o.preview for o in found.values())  # no terminator -> rejected
    assert len(found) == 8


def test_scan_free_only():
    buf, heap, out = _heap()
    mem = Mem(BytesReader({SEG: buf}))
    found = {o.address for o in _scanner(mem, heap).scan({"free"})}
    assert found == {out["fstr"], out["fbytes"], out["merged"], out["merged_plain"], out["merged_bytes"],
                     out["lfh_free"]}


def test_unreadable_page_resync():
    """The segment starts mid-page (FIRST = SEG + 0x70): a missing page must not hide the
    headers on the readable pages next to it."""
    buf, heap, out = _heap()
    full = {o.address for o in _scanner(Mem(BytesReader({SEG: buf})), heap).scan({"live", "free"})}
    hole = 0x1000  # drop one page in the middle: the walk resynchronises after it
    mem = Mem(BytesReader({SEG: buf[:hole], SEG + 2 * hole: buf[2 * hole:]}))
    found = {o.address for o in _scanner(mem, heap).scan({"live", "free"})}
    assert found <= full
    beyond = {a for a in full if a - SEG >= 2 * hole + 0x100}
    assert beyond and beyond <= found


def test_headerless_text_in_free_block():
    # a freed bytearray's buffer: no object header, the free-list links over its first 16 bytes
    body = b"".join(b"chunk=%04d;dst=mirror.invalid\n" % i for i in range(20))
    buf, heap, out = _heap()
    p = out["fbytes"] - SEG  # an 800+ byte free block: replace the bytes object in it
    raw = bytearray(buf)
    raw[p + 16:p + 832] = body.ljust(816, b"\0")
    mem = Mem(BytesReader({SEG: bytes(raw)}))
    rows = [o for o in _scanner(mem, heap).scan({"free"}) if o.type_name == "text"]
    assert [(o.address, o.heap, o.extent) for o in rows] == [(SEG + p + 16, "ntheap/raw", len(body))]
    assert not [o for o in _scanner(mem, heap).scan({"free"}, {"str"}) if o.type_name == "text"]
