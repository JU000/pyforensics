"""Large ``str`` / ``bytes`` objects (> 512 bytes) in glibc malloc memory, live and freed.

pymalloc serves requests up to 512 bytes (``SMALL_REQUEST_THRESHOLD``). Larger objects
- long source text, a model reply, a JSON document - go to ``PyMem_RawMalloc``, i.e.
glibc ``malloc``. They are found in two ways:

live   A type-pointer scan: every 8-aligned word equal to the address of the ``str`` or
       ``bytes`` type is a candidate ``ob_type``. To keep only malloc'd objects, the
       candidate must be 16-aligned, lie outside every pymalloc pool, be larger than
       512 bytes, and its glibc chunk header (the size word just before the object)
       must match the object's exact size: ``req2size(total)`` for a heap chunk
       (``+ < 32`` after an in-place shrinking realloc), or a page-rounded chunk with
       the IS_MMAPPED bit. A matching object whose ``ob_refcnt`` is 0 was deallocated
       but its header was not overwritten (its chunk was merged into a neighbour or
       the top chunk) and is reported as ``free``.

freed  ``free()`` overwrites the first 16 bytes of the user region (tcache: next +
       key; bins: fd + bk), i.e. ``ob_refcnt`` and ``ob_type``, so the type pointer
       is gone. The chunks of the main arena (``[heap]``) and of thread arenas are
       walked by their size fields. In every chunk without a type pointer, a former
       ``str`` is recognised by the invariants of a canonical compact string:
       ``length`` and ``state`` (kind 1/2/4, compact) intact, chunk size >= the size
       implied by ``length`` (exact unless the chunk was coalesced with the next one),
       NUL terminator at ``data[length]``, and a canonical charset (ASCII flag <=>
       every byte < 0x80; a 1-byte non-ASCII string has a byte >= 0x80; a 2-byte
       string has a char > 0xFF; a 4-byte string a char > 0xFFFF). A former ``bytes``
       needs an exact chunk size, ``ob_shash == -1`` (never hashed), and the NUL
       terminator.

       Two more cases apply only to chunks that are certainly free (the next chunk's
       PREV_INUSE bit is clear; tcache and fastbin chunks keep it set):

       large bin  a chunk >= 1 KiB sorted into a large bin also gets ``fd_nextsize`` /
                  ``bk_nextsize``, which overwrite ``length`` and ``hash`` of a str and
                  ``ob_size`` / ``ob_shash`` of a bytes object. A str is still recognised
                  by its ``state`` word: the length is recovered from the NUL terminator
                  and must fit the chunk; a bytes object's length is recovered from the
                  chunk size and its NUL terminator, and only text-like content (source,
                  JSON, config) is accepted - binary content has no invariant left.
       coalesced  an object whose chunk was merged into a *preceding* free chunk no longer
                  starts a chunk, but its header past the first 16 bytes is intact: the
                  inside of every free chunk is searched at 16-byte steps for str / bytes
                  headers that satisfy the invariants above.

       In a free chunk the last 8 bytes belong to the next chunk's ``prev_size``: an object
       that ended there lost up to 7 bytes and its terminator; it is still reported, with
       "[tail lost: glibc prev_size]" after the preview.

       Text without an object header is reported last, as type ``text`` (``malloc/raw``):
       in what is left of a certainly-free chunk, every run of at least ``MIN_RAW_TEXT``
       printable characters, 8-bit (ASCII / UTF-8) or UCS-4. That is where the body of a
       ``bytearray``, an ``io.StringIO`` buffer, or a str / bytes object whose header was
       overwritten ends up. Nothing says which object a run belonged to, whether it is
       complete, or that it was Python's at all (C libraries use the same heap).

Not recovered: freed mmapped chunks (unmapped); chunks reused by a later allocation;
binary buffers without a header; headerless buffers of <= 512 bytes (pymalloc blocks).
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from typing import Dict, Iterator, List, Optional, Sequence, Set, Tuple

from . import pymalloc
from . import paths
from .memory import Mem
from .objects import Decoder, TypeResolver
from .runtime import RuntimeInfo

SMALL_REQUEST_THRESHOLD = 512
MIN_CHUNK = 32
PAGE = 4096
ARENA_HEAP_MAX = 64 << 20  # HEAP_MAX_SIZE on 64-bit
MAX_OBJECT = 16 << 20  # do not decode beyond this
BLOCK = 1 << 20
MAX_INSIDE = 64 << 20  # search at most this much of one free chunk
TAIL = " [tail lost: glibc prev_size]"
MIN_RAW_TEXT = 128  # characters; shorter headerless runs are mostly stale C strings
RAW_OVERLAP = 4 * MIN_RAW_TEXT + 4
RAW_TEXT = re.compile(rb"(?:[\t\n\r -~]|[\xc3-\xf4][\x80-\xbf]{1,3}){%d,}" % MIN_RAW_TEXT)
# the first character fixes the alignment: a zero low byte (U+AE00) is only accepted after it
RAW_UCS4 = re.compile(rb"(?:[\t\n\r -~]\0|[^\0][\x01-\xff])\0\0"
                      rb"(?:[\t\n\r -~]\0\0\0|[\0-\xff][\x01-\xff]\0\0|[\0-\xff]{2}\x01\0){%d,}" % (MIN_RAW_TEXT - 1))


MAX_SHOWN = 2048  # default characters / bytes of a value in the output (freed --max-text)


def req2size(n: int) -> int:
    """glibc ``request2size`` on 64-bit (SIZE_SZ 8, MALLOC_ALIGNMENT 16)."""
    return max(MIN_CHUNK, (n + 8 + 15) & ~15)


def chunk_fits(size_word: int, total: int, coalesced_ok: bool = False) -> bool:
    csz = size_word & ~7
    if size_word & 2:  # IS_MMAPPED: page-rounded, object at chunk + 16
        return csz >= total + 16 and csz - total <= PAGE + 48 and csz % PAGE == 0
    exact = req2size(total)
    return exact <= csz and (coalesced_ok or csz < exact + MIN_CHUNK)


@dataclass
class MallocObject:
    address: int
    state: str  # live | free
    chunk_size: int
    type_name: str
    preview: str
    how: str  # type-pointer | structural ...
    extent: int = 0  # bytes of the object from its address (0: unknown)
    heap: str = ""  # Heap column when not glibc (e.g. ntheap, ntheap/lfh)


def heap_label(o: MallocObject) -> str:
    """Heap column for python.freed: how much of the header the recovery could trust."""
    if o.heap:
        return o.heap
    if "large bin" in o.how:
        return "malloc/largebin"
    if "coalesced" in o.how:
        return "malloc/coalesced"
    return "malloc"


class _Pages:
    """Block cache over a range; unreadable pages read as None."""

    def __init__(self, mem: Mem, start: int, end: int):
        self.mem, self.start, self.end = mem, start, end
        self.blocks: Dict[int, Optional[bytes]] = {}

    def _block(self, base: int) -> Optional[bytes]:
        if base not in self.blocks:
            if len(self.blocks) > 8:
                self.blocks.clear()
            size = min(BLOCK, self.end - base)
            data = self.mem.read(base, size)
            if data is None:  # partly unreadable: page by page, holes zero-filled
                parts, any_ok = [], False
                for off in range(0, size, PAGE):
                    p = self.mem.read(base + off, min(PAGE, size - off))
                    any_ok |= p is not None
                    parts.append(p if p is not None else bytes(min(PAGE, size - off)))
                data = b"".join(parts) if any_ok else None
            self.blocks[base] = data
        return self.blocks[base]

    def u64(self, addr: int) -> Optional[int]:
        if not self.start <= addr <= self.end - 8:
            return None
        base = self.start + (addr - self.start) // BLOCK * BLOCK
        blk = self._block(base)
        if blk is None or addr - base + 8 > len(blk):
            return self.mem.u64(addr)
        return struct.unpack_from("<Q", blk, addr - base)[0]


class MallocScanner:
    def __init__(self, mem: Mem, rt: RuntimeInfo, resolver: Optional[TypeResolver] = None):
        self.mem, self.rt = mem, rt
        self.types = resolver or TypeResolver(mem, rt)
        self.decoder = Decoder(mem, rt, self.types)
        o = rt.offsets
        f = (lambda s, n: o.get(s, n)) if o else (lambda s, n: None)
        self.ob_type = self.types.ob_type
        self.u_len, self.u_state = f("unicode_object", "length"), f("unicode_object", "state")
        self.u_ascii = f("unicode_object", "asciiobject_size")
        self.u_compact = f("unicode_object", "compactobject_size")
        self.b_size, self.b_sval = f("bytes_object", "ob_size"), f("bytes_object", "ob_sval")
        self.b_shash = f("bytes_object", "ob_shash")
        self.type_addr = {n: a for a, n in self.types.by_addr.items() if n in ("str", "bytes")}

    # -- sizes ----------------------------------------------------------------
    def _str_layout(self, head: bytes) -> Optional[Tuple[int, int, int, bool]]:
        """(total size, length, kind, ascii) from a str header, if its state is canonical."""
        if None in (self.u_len, self.u_state, self.u_ascii, self.u_compact):
            return None
        length = struct.unpack_from("<q", head, self.u_len)[0]
        bits = self.decoder.str_state(struct.unpack_from("<I", head, self.u_state)[0])
        if bits is None:
            return None
        kind, compact, ascii_ = bits[0], bits[1], bool(bits[2])
        if kind not in (1, 2, 4) or not compact or not 0 < length <= MAX_OBJECT or (ascii_ and kind != 1):
            return None
        data_off = self.u_ascii if ascii_ else self.u_compact
        return data_off + (length + 1) * kind, length, kind, ascii_

    def _bytes_total(self, head: bytes) -> Optional[int]:
        if None in (self.b_size, self.b_sval):
            return None
        n = struct.unpack_from("<q", head, self.b_size)[0]
        return self.b_sval + n + 1 if 0 < n <= MAX_OBJECT else None

    def total(self, tname: str, head: bytes) -> Optional[int]:
        if tname == "str":
            lay = self._str_layout(head)
            return lay[0] if lay else None
        return self._bytes_total(head)

    # -- previews -------------------------------------------------------------
    def _preview(self, addr: int, tname: str, head: bytes, limit: int) -> str:
        if tname == "str":
            s = self.decoder.decode_str(addr, head, limit)
            return "" if s is None else repr(s)
        n = struct.unpack_from("<q", head, self.b_size)[0]
        raw = self.mem.read(addr + self.b_sval, min(n, limit))
        return "" if raw is None else repr(raw) + ("…" if n > limit else "")

    # -- live -----------------------------------------------------------------
    def live(self, ranges: Sequence[Tuple[int, int]], pool_bases: Set[int], pool_size: int,
             types: Optional[Set[str]] = None, limit: int = MAX_SHOWN) -> Iterator[MallocObject]:
        pats = {struct.pack("<Q", a): n for n, a in self.type_addr.items() if not types or n in types}
        if not pats:
            return
        seen: Set[int] = set()
        for start, end in ranges:
            for hit, pat in self.mem.reader.find_any(list(pats), start, end):
                obj = hit - self.ob_type
                if obj % 16 or obj in seen or (obj & ~(pool_size - 1)) in pool_bases:
                    continue
                head = self.mem.read(obj - 8, 72)
                if head is None:
                    continue
                tname = pats[pat]
                total = self.total(tname, head[8:])
                if total is None or total <= SMALL_REQUEST_THRESHOLD:
                    continue
                if not chunk_fits(struct.unpack_from("<Q", head, 0)[0], total):
                    continue
                seen.add(obj)
                refcnt = struct.unpack_from("<q", head, 8)[0]
                state = "free" if refcnt == 0 else "live"
                yield MallocObject(obj, state, struct.unpack_from("<Q", head, 0)[0] & ~7, tname,
                                   self._preview(obj, tname, head[8:], limit), "type-pointer")

    # -- freed ----------------------------------------------------------------
    def heap_ranges(self, mappings) -> List[Tuple[int, int]]:
        """``[heap]`` (main arena) and thread-arena heaps (64 MiB-aligned, heap_info sane)."""
        out = []
        for m in mappings:
            if not m.writable:
                continue
            if m.path == "[heap]":
                out.append((m.start, m.end))
            elif not paths.is_file_path(m.path) and m.start % ARENA_HEAP_MAX == 0:
                size, mprot = self.mem.u64(m.start + 16), self.mem.u64(m.start + 24)
                if size and mprot and 0 < size <= ARENA_HEAP_MAX and mprot >= size and size % PAGE == 0:
                    out.append((m.start, min(m.end, m.start + size)))
        return out

    def _walk(self, start: int, end: int) -> Iterator[Tuple[int, int]]:
        """(chunk address, chunk size) by size fields; resynchronises after a bad header."""
        pages = _Pages(self.mem, start, end)

        def ok(p: int) -> Optional[int]:
            w = pages.u64(p + 8)
            if w is None or w & 2:  # an in-heap chunk is never IS_MMAPPED
                return None
            csz = w & ~7
            return csz if MIN_CHUNK <= csz and csz % 16 == 0 and p + csz <= end else None

        p, steps = start, 0
        while p + 16 <= end and steps < 50_000_000:
            steps += 1
            csz = ok(p)
            if csz is not None and (p + csz == end or ok(p + csz) is not None or p + csz + 16 > end):
                yield p, csz
                p += csz
                continue
            q, limit = p + 16, min(end, (p & ~(PAGE - 1)) + 2 * PAGE)  # resync on two valid headers
            while q < limit:
                c = ok(q)
                if c is not None and ok(q + c) is not None:
                    break
                q += 16
            p = q if q < limit else limit

    def freed(self, mappings, types: Optional[Set[str]] = None, limit: int = MAX_SHOWN) -> Iterator[MallocObject]:
        want_str = (not types or "str" in types) and self.u_len is not None
        want_bytes = (not types or "bytes" in types) and self.b_size is not None
        known = set(self.types.by_addr)
        for start, end in self.heap_ranges(mappings):
            for p, csz in self._walk(start, end):
                if csz < req2size(SMALL_REQUEST_THRESHOLD + 1):
                    continue
                # certainly free: the next chunk's PREV_INUSE is clear, or this is the top chunk
                # (tcache / fastbin chunks keep PREV_INUSE set and are only checked at the start)
                nxt = self.mem.u64(p + csz + 8) if p + csz + 16 <= end else None
                free = p + csz >= end - 16 or (nxt is not None and not nxt & 1)
                obj = p + 16
                head = self.mem.read(obj, 64)
                r = None
                if head is not None and struct.unpack_from("<Q", head, self.ob_type)[0] not in known:
                    r = self._try(obj, head, csz, free, want_str, want_bytes, limit)
                found = [r] if r is not None else []
                if r is not None:
                    yield r
                if free:
                    for x in self._inside(p, csz, obj + (r.extent if r else 16), want_str, want_bytes,
                                          known, limit):
                        found.append(x)
                        yield x
                    if not types or "text" in types:
                        yield from self.raw_text(obj, p + csz, csz, found, limit)

    def raw_text(self, lo: int, hi: int, csz: int, found: Sequence[MallocObject], limit: int,
                 heap: str = "malloc/raw") -> Iterator[MallocObject]:
        """Printable runs in ``[lo, hi)`` (inside one free chunk) outside the ``found`` objects.
        Free chunks are read in blocks; a run crossing a block border is read whole."""
        taken = sorted((o.address, o.address + max(o.extent, 1)) for o in found)
        pos, hi = lo, min(hi, lo + MAX_INSIDE)
        while pos < hi:
            size = min(BLOCK, hi - pos)
            last = pos + size >= hi
            data = self._read_holes(pos, size)
            # runs that start in the overlap are left to the next block, where they are complete
            step = cut = size if last else size - RAW_OVERLAP
            runs = sorted((m.start(), m.end(), kind, m.group()) for rx, kind in ((RAW_TEXT, 1), (RAW_UCS4, 4))
                          for m in rx.finditer(data)) if data else []
            for start, end, kind, raw in runs:
                if start >= cut:
                    break
                if not last and end > size - 4 and start > 0:
                    step = start  # goes on in the next block: read it again from its start
                    break
                step = max(step, end)
                a = pos + start
                if any(s < a + len(raw) and a < e for s, e in taken):
                    continue
                text = raw.decode("utf-32-le" if kind == 4 else "utf-8", "replace")
                head = text[:4096]
                if len(text) < MIN_RAW_TEXT or len(set(head)) < 4 \
                        or sum(c.isprintable() or c in "\n\r\t" for c in head) < 0.95 * len(head):
                    continue
                yield MallocObject(a, "free", csz, "text", repr(text[:limit] + ("…" if len(text) > limit else "")),
                                   "raw text" + (" (UCS-4)" if kind == 4 else ""), len(raw), heap)
            pos += step

    def _try(self, obj: int, head: bytes, csz: int, free: bool, want_str: bool, want_bytes: bool,
             limit: int, strict: bool = False) -> Optional[MallocObject]:
        r = self._freed_str(obj, head, csz, limit, strict) if want_str else None
        if r is None and want_bytes:
            r = self._freed_bytes(obj, head, csz, limit)
        if r is None and free and want_str:
            r = self._largebin_str(obj, head, csz, limit)
        if r is None and free and want_bytes:
            r = self._largebin_bytes(obj, head, csz, limit)
        return r

    def _read_holes(self, addr: int, size: int) -> Optional[bytes]:
        """Read ``size`` bytes; unreadable pages become zeros (None if nothing is readable)."""
        data = self.mem.read(addr, size)
        if data is not None:
            return data
        parts, ok, a, stop = [], False, addr, addr + size
        while a < stop:
            n = min(PAGE - a % PAGE, stop - a)
            part = self.mem.read(a, n)
            ok |= part is not None
            parts.append(part if part is not None else bytes(n))
            a += n
        return b"".join(parts) if ok else None

    def _inside(self, p: int, csz: int, skip_to: int, want_str: bool, want_bytes: bool,
                known: Set[int], limit: int) -> Iterator[MallocObject]:
        """Objects of chunks merged into the free chunk at ``p``: their own chunk header
        (size word) and object header past the first 16 bytes are intact."""
        csz = min(csz, MAX_INSIDE)
        q = max(skip_to, p + 32) - p
        q += (-q) % 16  # q: candidate object offset (16-aligned, size word at q - 8)
        while q + 64 <= csz:
            span = min(BLOCK, csz - q)
            data = self._read_holes(p + q - 16, span + 16 + 64)
            if data is None:
                q += span
                continue
            i, stop = 16, 16 + span
            while i < stop and i + 64 <= len(data):
                size_word = struct.unpack_from("<Q", data, i - 8)[0]
                inner = size_word & ~7
                if not (size_word & 2) and inner >= req2size(SMALL_REQUEST_THRESHOLD + 1) \
                        and inner % 16 == 0 and q + i - 32 + inner <= csz:
                    head = data[i:i + 64]
                    if struct.unpack_from("<Q", head, self.ob_type)[0] not in known:
                        obj = p + q + i - 16
                        r = self._try(obj, head, inner, True, want_str, want_bytes, limit, strict=True)
                        if r is not None:
                            how = r.how + ", coalesced" if "(" in r.how else "structural (coalesced)"
                            yield MallocObject(r.address, r.state, r.chunk_size, r.type_name, r.preview,
                                               how, r.extent)
                            i += max(16, (r.extent + 15) & ~15)
                            continue
                i += 16
            q += i - 16

    def _tail_lost(self, obj: int, csz: int) -> bool:
        """A free chunk lends its last 8 bytes to the next chunk's ``prev_size``, which glibc
        sets to the chunk size: an object ending there lost its last bytes and terminator."""
        return self.mem.u64(obj + csz - 16) == csz

    @staticmethod
    def _heapish(word: int) -> bool:
        """``fd_nextsize`` / ``bk_nextsize`` (or what a small / unsorted bin stay left there):
        0 or a 16-aligned canonical user-space address."""
        return word == 0 or (word % 16 == 0 and 0x1000 <= word < (1 << 47))

    def _largebin_str(self, obj: int, head: bytes, csz: int, limit: int) -> Optional[MallocObject]:
        if None in (self.u_len, self.u_state, self.u_ascii, self.u_compact):
            return None
        w1, w2 = struct.unpack_from("<QQ", head, 16)  # fd_nextsize, bk_nextsize
        if not (self._heapish(w1) and self._heapish(w2)):
            return None
        # CPython sets the state *bitfield* member by member; the rest of the word keeps whatever
        # the memory held before, so only the low byte (all defined bits) is meaningful
        bits = self.decoder.str_state(head[self.u_state])
        if bits is None:
            return None
        kind, compact, ascii_ = bits[0], bits[1], bool(bits[2])
        if kind != 1 or not compact:  # 2/4-byte strings: the terminator is not findable reliably
            return None
        data_off = self.u_ascii if ascii_ else self.u_compact
        room = min(csz - 16 - data_off, MAX_OBJECT)  # up to the next chunk's prev_size
        raw = self._read_holes(obj + data_off, room) if room > 0 else None
        if raw is None:
            return None
        length, note = raw.find(b"\0"), ""
        if length < 0 and self._tail_lost(obj, csz):
            length, note = len(raw), TAIL  # the terminator was in the overwritten word
        if length <= 0 or data_off + length + 1 <= SMALL_REQUEST_THRESHOLD:
            return None
        if not note and not chunk_fits(csz | 1, data_off + length + 1, coalesced_ok=True):
            return None
        body = raw[:length]
        if ascii_ != (max(body) < 0x80):
            return None
        text = body.decode("latin-1")
        if sum(c.isprintable() or c in "\n\r\t" for c in text[:4096]) < 0.95 * min(length, 4096):
            return None
        prev = repr(text[:limit] + ("…" if length > limit else "")) + note
        return MallocObject(obj, "free", csz, "str", prev, "structural (large bin: length from terminator)",
                            data_off + length + 1)

    def _largebin_bytes(self, obj: int, head: bytes, csz: int, limit: int) -> Optional[MallocObject]:
        if None in (self.b_size, self.b_sval):
            return None
        w1, w2 = struct.unpack_from("<QQ", head, self.b_size)
        if not (self._heapish(w1) and self._heapish(w2)):
            return None
        # exact chunk: req2size(b_sval + n + 1) == csz  ->  16 candidate lengths
        hi = csz - 8 - self.b_sval - 1
        lost = self._tail_lost(obj, csz)
        if lost:
            hi -= 8  # the last word is the next chunk's prev_size now
        raw = self.mem.read(obj + self.b_sval, hi + 1)
        if raw is None:
            return None
        n, note = None, ""
        for cand in range(hi, max(hi - 16, 0), -1):
            if req2size(self.b_sval + cand + 1) == csz and raw[cand] == 0 and (cand == 0 or raw[cand - 1] != 0):
                n = cand
                break
        if n is None and lost and raw[-1] != 0:
            n, note = hi + 1, TAIL
        if n is None or self.b_sval + n + 1 <= SMALL_REQUEST_THRESHOLD:
            return None
        body = raw[:n]
        if b"\0" in body or sum(32 <= c < 127 or c in (9, 10, 13) for c in body) < 0.95 * n:
            return None  # only text-like bytes: no other invariant survives
        return MallocObject(obj, "free", csz, "bytes",
                            repr(body[:limit]) + ("…" if n > limit else "") + note,
                            "structural (large bin: length from chunk size, text only)",
                            self.b_sval + n + 1)

    def _freed_str(self, obj: int, head: bytes, csz: int, limit: int, strict: bool = False) -> Optional[MallocObject]:
        """``strict`` (objects inside a merged free chunk, where any 16-byte step is tried):
        the text must also be mostly printable."""
        lay = self._str_layout(head)
        if lay is None:
            return None
        total, length, kind, ascii_ = lay
        if total <= SMALL_REQUEST_THRESHOLD or not chunk_fits(csz | 1, total, coalesced_ok=True):
            return None
        data_off = self.u_ascii if ascii_ else self.u_compact
        raw = self.mem.read(obj + data_off, (length + 1) * kind)
        note = ""
        if raw is not None and raw[length * kind:] != bytes(kind):
            keep = csz - 16 - data_off
            if total > csz - 16 and req2size(total) == csz and self._tail_lost(obj, csz):
                raw, note = raw[: keep - keep % kind], TAIL
            else:
                return None
        if raw is None:
            return None
        body = raw[: length * kind]
        if kind == 1:
            hi = max(body)
            if ascii_ != (hi < 0x80):
                return None
            text = body.decode("latin-1")
        else:
            try:
                text = body.decode("utf-16-le" if kind == 2 else "utf-32-le")
            except UnicodeDecodeError:
                return None
            mx = max(map(ord, text))
            if mx <= (0xFF if kind == 2 else 0xFFFF):
                return None
        if strict and sum(c.isprintable() or c in "\n\r\t" for c in text[:4096]) < 0.95 * min(len(text), 4096):
            return None
        prev = repr(text[:limit] + ("…" if length > limit else "")) + note
        return MallocObject(obj, "free", csz, "str", prev, "structural", total)

    def _freed_bytes(self, obj: int, head: bytes, csz: int, limit: int) -> Optional[MallocObject]:
        total = self._bytes_total(head)
        if total is None or total <= SMALL_REQUEST_THRESHOLD or not chunk_fits(csz | 1, total):
            return None
        if self.b_shash is None or struct.unpack_from("<q", head, self.b_shash)[0] != -1:
            return None  # ob_shash set (hashed once) or unknown: too weak a signal
        n, note = total - self.b_sval - 1, ""
        if self.mem.read(obj + self.b_sval + n, 1) != b"\0":
            if not (total > csz - 16 and self._tail_lost(obj, csz)):
                return None
            note = TAIL
        keep = csz - 16 - self.b_sval if note else n
        raw = self.mem.read(obj + self.b_sval, min(n, keep, limit))
        if raw is None:
            return None
        return MallocObject(obj, "free", csz, "bytes", repr(raw) + ("…" if n > limit else "") + note,
                            "structural", total)


class GlibcHeap:
    """glibc heap chunk walking only (no object decoding), for other scanners."""

    def __init__(self, mem: Mem):
        self.mem = mem

    heap_ranges = MallocScanner.heap_ranges
    walk = MallocScanner._walk

    def certainly_free(self, p: int, csz: int, end: int) -> bool:
        """The next chunk's PREV_INUSE is clear, or this is the top chunk."""
        nxt = self.mem.u64(p + csz + 8) if p + csz + 16 <= end else None
        return p + csz >= end - 16 or (nxt is not None and not nxt & 1)


def scan(mem: Mem, rt: RuntimeInfo, mappings, ranges: Sequence[Tuple[int, int]],
         states: Set[str], types: Optional[Set[str]] = None, limit: int = MAX_SHOWN) -> Iterator[MallocObject]:
    if rt.offsets is None or rt.free_threaded:
        return
    if types and not types & {"str", "bytes", "text"}:
        return
    ms = MallocScanner(mem, rt)
    lay = pymalloc.layout_for(rt)
    if lay is None:
        return
    pool_size = lay.pool_size
    pools = {p.address for p in pymalloc.iter_pools(mem, ranges, lay)}
    live_found: Set[int] = set()
    for o in ms.live(ranges, pools, pool_size, types, limit):
        live_found.add(o.address)
        if o.state in states:
            yield o
    if "free" in states:
        for o in ms.freed(mappings, types, limit):
            if o.address not in live_found:
                yield o
