"""Large str/bytes in glibc malloc chunks: live by type pointer, freed by structure."""

import struct

import pytest

from pyforensics import mallocobj, objects, offset_tables, runtime
from pyforensics.memory import BytesReader, Mem
from pyforensics.version import PyVersion

HEAP = 0x5555_0000_0000
STR_T, BYTES_T = 0x7F00_0000_1000, 0x7F00_0000_2000
ASCII = 4 | 32 | 64  # kind 1, compact, ascii (state byte)


def _rt():
    offs, how = offset_tables.lookup(PyVersion(3, 12, 3))
    assert offs is not None, how
    return runtime.RuntimeInfo(address=None, version=PyVersion(3, 12, 3), free_threaded=False,
                               method="t", offsets=offs)


def _str_obj(text: bytes, w0: int, w1: int) -> bytes:
    """3.12 compact ASCII str: refcnt|type|length|hash|state|data NUL."""
    return struct.pack("<QQqqI", w0, w1, len(text), -1, ASCII).ljust(40, b"\0") + text + b"\0"


def _bytes_obj(data: bytes, w0: int, w1: int) -> bytes:
    return struct.pack("<QQqq", w0, w1, len(data), -1) + data + b"\0"


def _heap():
    buf = bytearray(0x4000)
    pos = [0]

    def chunk(obj: bytes, size=None):
        """chunk at pos: prev_size | size | user (usable csz - 8: overlaps the next prev_size)."""
        p, size = pos[0], size or mallocobj.req2size(len(obj))
        assert len(obj) <= size - 8
        struct.pack_into("<Q", buf, p + 8, size | 1)
        buf[p + 16 : p + 16 + len(obj)] = obj
        pos[0] += size
        return HEAP + p + 16

    live = chunk(_str_obj(b"# LIVE " + b"x" * 600, 1, STR_T))
    small = chunk(_str_obj(b"short", 1, STR_T))  # <= 512 B: pymalloc's, not ours
    # tcache-freed: next pointer + key overwrite ob_refcnt / ob_type
    fstr = chunk(_str_obj(b"# FREED " + b"y" * 700, 0x5555_0000_0123, 0x1122_3344_5566_7788))
    fbytes = chunk(_bytes_obj(b"B" * 800, 0x5555_0000_0456, 0x99AA_BBCC_DDEE_FF00))
    bad = bytearray(_str_obj(b"z" * 600, 0x5555_0000_0789, 0x1234))
    bad[-1] = 0x41  # no NUL terminator -> not a str
    chunk(bytes(bad))
    struct.pack_into("<Q", buf, pos[0] + 8, (len(buf) - pos[0]) | 1)  # top chunk
    return bytes(buf), live, small, fstr, fbytes


def _scanner(mem):
    rt = _rt()
    res = objects.TypeResolver(mem, rt)
    res.by_addr = {STR_T: "str", BYTES_T: "bytes"}
    return mallocobj.MallocScanner(mem, rt, res)


def test_req2size_and_chunk_fit():
    assert mallocobj.req2size(641) == 656
    assert mallocobj.chunk_fits(656 | 1, 641)
    assert not mallocobj.chunk_fits(656 + 64, 641)  # too big unless coalesced
    assert mallocobj.chunk_fits(656 + 64, 641, coalesced_ok=True)
    assert mallocobj.chunk_fits(0x2000 | 2, 0x1500)  # mmapped, page-rounded


def test_live_and_freed_large_objects():
    data, live, small, fstr, fbytes = _heap()
    mem = Mem(BytesReader({HEAP: data}))
    ms = _scanner(mem)
    found = {o.address: o for o in ms.live([(HEAP, HEAP + len(data))], set(), 0x4000)}
    assert set(found) == {live}
    assert found[live].state == "live" and found[live].preview.startswith("'# LIVE x")

    maps = [runtime.Mapping(HEAP, HEAP + len(data), "[heap]", True)]
    freed = {o.address: o for o in ms.freed(maps)}
    assert set(freed) == {fstr, fbytes}
    assert freed[fstr].type_name == "str" and freed[fstr].preview.startswith("'# FREED y")
    assert freed[fbytes].type_name == "bytes" and freed[fbytes].preview.startswith("b'BBB")
    assert small not in freed


def _free_heap():
    """Chunks freed into glibc bins (next chunk's PREV_INUSE clear)."""
    buf = bytearray(0x6000)
    pos = [0]

    def chunk(obj: bytes, size=None, free=True):
        p, size = pos[0], size or mallocobj.req2size(len(obj))
        struct.pack_into("<Q", buf, p + 8, size | 1)
        buf[p + 16 : p + 16 + len(obj)] = obj[: size - 8]
        if free:  # next chunk: prev_size = size, PREV_INUSE clear (set below by its own header)
            struct.pack_into("<Q", buf, p + size, size)
        pos[0] += size
        return HEAP + p + 16, p, size

    def fix_inuse(p, size, free):
        nxt = p + size
        w = struct.unpack_from("<Q", buf, nxt + 8)[0]
        struct.pack_into("<Q", buf, nxt + 8, (w & ~1) if free else (w | 1))

    # large bin: fd, bk, fd_nextsize, bk_nextsize over refcnt/type/length/hash; the state word
    # keeps garbage above the bitfield byte; the terminator lands in the next prev_size
    text = b"# STAGE " + b"s" * (1024 - 40 - 8 - 1 - 4)
    o = bytearray(_str_obj(text, 0, 0))
    struct.pack_into("<QQQQ", o, 0, 0x7F00_0000_9000, 0x7F00_0000_9000, HEAP + 0x100, HEAP + 0x100)
    o[33:36] = b"zz!"  # garbage in the rest of the 32-bit state word
    lb, lbp, lbs = chunk(bytes(o), 1024)
    # binary bytes in a large bin: no invariant left, must not be reported
    ob = bytearray(_bytes_obj(bytes(range(256)) * 4, 0, 0))
    struct.pack_into("<QQQQ", ob, 0, 0x7F00_0000_9000, 0x7F00_0000_9000, 0, 0)
    bb, bbp, bbs = chunk(bytes(ob))
    # coalesced: a freed str chunk merged into the preceding free chunk keeps its own header
    inner = _str_obj(b"# MERGED " + b"m" * 600, 0x5555_0000_0001, 0x1111)
    outer_p, outer_size = pos[0], 0x900
    struct.pack_into("<Q", buf, outer_p + 8, outer_size | 1)
    struct.pack_into("<QQ", buf, outer_p + 16, 0x7F00_0000_9000, 0x7F00_0000_9000)
    ip = outer_p + 0x40
    struct.pack_into("<Q", buf, ip + 8, mallocobj.req2size(len(inner)) | 1)
    buf[ip + 16 : ip + 16 + len(inner)] = inner
    struct.pack_into("<Q", buf, outer_p + outer_size, outer_size)
    pos[0] += outer_size
    merged = HEAP + ip + 16
    struct.pack_into("<Q", buf, pos[0] + 8, 0x100 | 1)  # an in-use chunk after it
    pos[0] += 0x100
    struct.pack_into("<Q", buf, pos[0] + 8, (len(buf) - pos[0]) | 1)  # top
    for p, s in ((lbp, lbs), (bbp, bbs), (outer_p, outer_size)):
        fix_inuse(p, s, True)
    return bytes(buf), lb, bb, merged


def test_largebin_tail_lost_and_coalesced():
    data, lb, bb, merged = _free_heap()
    mem = Mem(BytesReader({HEAP: data}))
    ms = _scanner(mem)
    maps = [runtime.Mapping(HEAP, HEAP + len(data), "[heap]", True)]
    freed = {o.address: o for o in ms.freed(maps)}
    assert lb in freed and freed[lb].type_name == "str"
    assert freed[lb].preview.startswith("'# STAGE sss") and freed[lb].preview.endswith(mallocobj.TAIL)
    assert mallocobj.heap_label(freed[lb]) == "malloc/largebin"
    assert bb not in freed
    assert merged in freed and freed[merged].preview.startswith("'# MERGED m")
    assert mallocobj.heap_label(freed[merged]) == "malloc/coalesced"


def _raw_heap(parts, size=0x3000):
    """One free (unsorted) chunk holding ``parts`` {offset in chunk: bytes}, then an in-use chunk and top."""
    buf = bytearray(size + 0x400)
    struct.pack_into("<QQQ", buf, 8, size | 1, 0x7F00_0000_9000, 0x7F00_0000_9000)
    for off, data in parts.items():
        buf[off : off + len(data)] = data
    struct.pack_into("<QQ", buf, size, size, 0x100)  # PREV_INUSE clear: the chunk before is free
    struct.pack_into("<Q", buf, size + 0x108, 0x300 | 1)  # top
    return bytes(buf)


def _freed_text(parts, types=None):
    data = _raw_heap(parts)
    ms = _scanner(Mem(BytesReader({HEAP: data})))
    maps = [runtime.Mapping(HEAP, HEAP + len(data), "[heap]", True)]
    return {o.address - HEAP: o for o in ms.freed(maps, *([types] if types else []))}


def test_headerless_text_in_free_chunk():
    body = b"".join(b"chunk=%04d;dst=mirror.invalid\n" % i for i in range(20))  # a freed bytearray's buffer
    dms = "dm|mina|secret \ud55c\uae00 note %d\n"
    ucs4 = "".join(dms % i for i in range(12)).encode("utf-32-le")  # a freed io.StringIO buffer
    obj = _str_obj(b"# MERGED " + b"mn op" * 150, 0x5555_0000_0001, 0x1111)
    p = 0x1800
    found = _freed_text({0x101: body, 0x1000: ucs4, 0x800: b"too short " * 5, 0xA00: b"A" * 300,
                         p + 8: struct.pack("<Q", mallocobj.req2size(len(obj)) | 1), p + 16: obj})
    assert found[0x101].type_name == "text" and mallocobj.heap_label(found[0x101]) == "malloc/raw"
    assert found[0x101].extent == len(body) and "chunk=0000;dst=mirror.invalid" in found[0x101].preview
    assert "dm|mina|secret \ud55c\uae00 note 0" in found[0x1000].preview and found[0x1000].extent == len(ucs4)
    # short runs and padding are not reported; a recovered object's text is not repeated
    assert sorted(o.type_name for o in found.values()) == ["str", "text", "text"]


def test_headerless_text_type_filter():
    parts = {0x101: b"0123456789abcdef" * 20}
    assert [o.type_name for o in _freed_text(parts, {"text"}).values()] == ["text"]
    assert not _freed_text(parts, {"str", "bytes"})


@pytest.mark.parametrize("at", range(0x400 - 330, 0x400 + 8, 7))
def test_headerless_text_across_read_blocks(monkeypatch, at):
    # a run is reported once and whole wherever the read block border falls
    monkeypatch.setattr(mallocobj, "BLOCK", 0x400)
    body = b"0123456789abcdef" * 20
    assert {a: o.extent for a, o in _freed_text({at + 16: body}).items()} == {at + 16: len(body)}
