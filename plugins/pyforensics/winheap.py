"""Large ``str`` / ``bytes`` objects (> 512 bytes) in the Windows NT heap, live and freed.

On Windows ``PyMem_RawMalloc`` is the UCRT ``malloc``, i.e. ``HeapAlloc`` on the process
heap. That heap has two allocators, and an object lives in one of them:

back end  Blocks in the heap segments, each preceded by a 16-byte ``_HEAP_ENTRY``. Bytes
          8-15 of the header are XOR-encoded with the heap's ``Encoding`` entry, and the
          decoded header carries a checksum (``SmallTagIndex`` = XOR of the two ``Size``
          bytes and ``Flags``), so headers are walked and validated without guessing.
          ``Size`` counts 16-byte units; for a busy block ``UnusedBytes`` is the slack, so
          ``Size * 16 - UnusedBytes`` is the exact size the caller asked for.
          ``HeapFree`` puts the free-list ``LIST_ENTRY`` in the first 16 bytes of the user
          region, i.e. over ``ob_refcnt`` and ``ob_type``, and may merge the block with
          free neighbours. Freed objects are therefore recognised by structure, with the
          same str / bytes invariants as for glibc (``mallocobj``); an object merged into a
          preceding free block is found by its old header, which still decodes and passes
          the checksum (the heap leaves the headers it merges decoded, so both forms are tried).
LFH       The low-fragmentation front end serves sizes up to 16 KiB from runs of
          equal-sized blocks inside back-end blocks. Its header is encoded with a key the
          dump does not expose, but its ``UnusedBytes`` byte is stored in clear: bit 0x80
          marks an LFH block, and exactly 0x80 a free one. Freeing an LFH block changes
          only that header and the run's bitmap, so a freed object keeps ``ob_type`` and
          its content, with ``ob_refcnt`` 0. Objects in LFH blocks are found by their type
          pointer.
raw text  Printable runs in free back-end blocks that belong to no recognised object are
          reported as type ``text`` (``ntheap/raw``), as for glibc.
large     Requests above the heap's ``VirtualMemoryThreshold`` get their own
          ``VirtualAlloc`` region (``VirtualAllocdBlocks``). Freeing releases the region,
          so only live objects are found there.

Structure layouts (``_PEB``, ``_HEAP``, ``_HEAP_SEGMENT``, ``_HEAP_ENTRY``) come from the
kernel symbol table (the ``Rtl`` heap code is in the kernel too); the OS adapter reads them
into :class:`NtHeap`. Not handled: the segment heap (``HEAP_SEGMENT`` signature, used by
UWP apps and processes that opt in), whose blocks are not parsed.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Iterator, List, Optional, Sequence, Set, Tuple

from . import mallocobj, pymalloc
from .memory import Mem
from .runtime import RuntimeInfo

NT_HEAP_SIGNATURE = 0xEEFFEEFF
LFH_FLAG = 0x80
MAX_WALK = 20_000_000


@dataclass
class EntryLayout:
    """Byte offsets inside ``_HEAP_ENTRY`` (from the kernel symbol table)."""

    size: int  # USHORT, 16-byte units
    flags: int  # UCHAR, bit 0 = busy
    tag: int  # SmallTagIndex: checksum of the decoded header
    unused: int  # UnusedBytes
    length: int = 16  # sizeof(_HEAP_ENTRY), also the block granularity


@dataclass
class NtHeap:
    address: int
    encoding: bytes  # the heap's Encoding entry (16 bytes; zeros if headers are not encoded)
    segments: List[Tuple[int, int]]  # (FirstEntry, LastValidEntry)
    ranges: List[Tuple[int, int]]  # (segment base, LastValidEntry): where LFH runs live too
    virtual_blocks: List[int] = field(default_factory=list)  # user address of each VirtualAlloc block
    entry: EntryLayout = field(default_factory=lambda: EntryLayout(8, 10, 11, 15))


@dataclass
class Header:
    size: int  # bytes
    busy: bool
    unused: int


def decode(heap: NtHeap, raw: bytes, encoded: bool = True) -> Optional[Header]:
    """Decode one back-end ``_HEAP_ENTRY``; None unless its checksum holds."""
    e = heap.entry
    if raw is None or len(raw) < e.length:
        return None
    d = bytes(a ^ b for a, b in zip(raw[: e.length], heap.encoding)) if encoded and any(heap.encoding) else raw
    units = d[e.size] | d[e.size + 1] << 8
    if units == 0 or d[e.tag] != d[e.size] ^ d[e.size + 1] ^ d[e.flags]:
        return None
    return Header(units * e.length, bool(d[e.flags] & 1), d[e.unused])


def decode_old(heap: NtHeap, raw: bytes) -> Optional[Header]:
    """Header of a block merged into a free block: the heap decodes the headers it merges in
    place and does not encode them again, so the plain form is tried too."""
    return decode(heap, raw) or decode(heap, raw, encoded=False)


class _PageReader:
    """Page-granular cache; a page that cannot be read is None (never zero-filled, so a
    missing page cannot hide the headers of its readable neighbours)."""

    def __init__(self, mem: Mem):
        self.mem = mem
        self.pages = {}

    def read16(self, addr: int) -> Optional[bytes]:
        page, off = addr & ~(mallocobj.PAGE - 1), addr % mallocobj.PAGE
        if off + 16 > mallocobj.PAGE:  # headers are 16-aligned: never straddle a page
            return self.mem.read(addr, 16)
        if page not in self.pages:
            if len(self.pages) > 1024:
                self.pages.clear()
            self.pages[page] = self.mem.read(page, mallocobj.PAGE)
        data = self.pages[page]
        return None if data is None else data[off:off + 16]


def walk(mem: Mem, heap: NtHeap) -> Iterator[Tuple[int, Header]]:
    """``(header address, header)`` of every back-end block, segment by segment.

    Uncommitted ranges and non-resident pages are skipped: the walk resynchronises on two
    consecutive valid headers (checksum) at 16-byte steps."""
    g = heap.entry.length
    pages = _PageReader(mem)
    for first, last in heap.segments:

        def hdr(p: int) -> Optional[Header]:
            h = decode(heap, pages.read16(p))
            return h if h is not None and p + h.size <= last else None

        def next_ok(p: int, h: Header) -> bool:
            """The following header is valid, or not readable (uncommitted / not resident)."""
            n = p + h.size
            return n + g > last or pages.read16(n) is None or hdr(n) is not None

        p, steps = first, 0
        while p + g <= last and steps < MAX_WALK:
            steps += 1
            if pages.read16(p) is None:  # uncommitted range / page not resident
                p = (p + 8 & ~(mallocobj.PAGE - 1)) + mallocobj.PAGE
                continue
            h = hdr(p)
            if h is not None and next_ok(p, h):
                yield p, h
                p += h.size
                continue
            q, limit = p + g, min(last, (p & ~(mallocobj.PAGE - 1)) + 2 * mallocobj.PAGE)
            while q < limit:
                c = hdr(q)
                if c is not None and q + c.size < last and hdr(q + c.size) is not None:
                    break
                q += g
            p = q if q < limit else limit


class NtHeapScanner(mallocobj.MallocScanner):
    """``MallocScanner``'s str / bytes recognisers over NT heap blocks."""

    def __init__(self, mem: Mem, rt: RuntimeInfo, heaps: Sequence[NtHeap], resolver=None):
        super().__init__(mem, rt, resolver)
        self.heaps = list(heaps)

    def _tail_lost(self, obj: int, csz: int) -> bool:
        return False  # no glibc prev_size: the next header is not written over the tail

    @staticmethod
    def _obj(o: mallocobj.MallocObject, heap: str, how: Optional[str] = None) -> mallocobj.MallocObject:
        return mallocobj.MallocObject(o.address, o.state, o.chunk_size, o.type_name, o.preview,
                                      how or o.how, o.extent, heap)

    def _typed(self, obj: int, head: bytes) -> Optional[Tuple[str, int, int]]:
        """(type name, total size, refcnt) of a large str / bytes with its type pointer."""
        tname = self.types.by_addr.get(struct.unpack_from("<Q", head, self.ob_type)[0])
        if tname not in self.type_addr:
            return None
        total = self.total(tname, head)
        if total is None or total <= mallocobj.SMALL_REQUEST_THRESHOLD:
            return None
        return tname, total, struct.unpack_from("<q", head, 0)[0]

    # -- scan -----------------------------------------------------------------
    def scan(self, states: Set[str], types: Optional[Set[str]] = None, pool_bases: Set[int] = frozenset(),
             pool_size: int = 1, limit: int = mallocobj.MAX_SHOWN) -> Iterator[mallocobj.MallocObject]:
        want = {n for n in ("str", "bytes") if not types or n in types}
        want_str = "str" in want and self.u_len is not None
        want_bytes = "bytes" in want and self.b_size is not None
        known = set(self.types.by_addr)
        seen: Set[int] = set()
        for heap in self.heaps:
            starts: Set[int] = set()
            for p, h in walk(self.mem, heap):
                obj = p + heap.entry.length
                starts.add(obj)
                if h.size < mallocobj.req2size(mallocobj.SMALL_REQUEST_THRESHOLD + 1):
                    continue
                head = self.mem.read(obj, 64)
                if head is None:
                    continue
                t = self._typed(obj, head)
                if h.busy:
                    # exact request size: Size * 16 - UnusedBytes
                    if t and t[0] in want and h.size - h.unused == t[1]:
                        o = self._live(obj, t, h.size, head, limit, "ntheap")
                        if o.state in states:
                            seen.add(obj)
                            yield o
                    continue
                if "free" not in states:
                    continue
                r = None
                if struct.unpack_from("<Q", head, self.ob_type)[0] not in known:
                    r = self._freed_str(obj, head, h.size, limit) if want_str else None
                    if r is None and want_bytes:
                        r = self._freed_bytes(obj, head, h.size, limit)
                    if r is None and want_bytes:
                        r = self._merged_bytes(heap, p, obj, head, h.size, limit)
                found = [r] if r is not None else []
                if r is not None:
                    seen.add(obj)
                    yield self._obj(r, "ntheap")
                for x in self._inside(heap, p, h.size, obj + (r.extent if r else 16), want_str, want_bytes,
                                      known, limit, seen):
                    found.append(x)
                    yield x
                if not types or "text" in types:
                    yield from self.raw_text(obj, p + h.size, h.size, found, limit, "ntheap/raw")
            yield from self._lfh(heap, starts, want, states, pool_bases, pool_size, limit, seen)
            if "live" in states:
                for obj in heap.virtual_blocks:
                    head = self.mem.read(obj, 64)
                    t = self._typed(obj, head) if head else None
                    if t and t[0] in want and t[2] > 0 and obj not in seen:
                        seen.add(obj)
                        yield self._live(obj, t, 0, head, limit, "ntheap/virtual")

    def _live(self, obj: int, t: Tuple[str, int, int], size: int, head: bytes, limit: int,
              label: str) -> mallocobj.MallocObject:
        tname, total, refcnt = t
        return mallocobj.MallocObject(obj, "free" if refcnt == 0 else "live", size, tname,
                                      self._preview(obj, tname, head, limit), "type-pointer", total, label)

    def _lfh(self, heap: NtHeap, starts: Set[int], want: Set[str], states: Set[str], pool_bases: Set[int],
             pool_size: int, limit: int, seen: Set[int]) -> Iterator[mallocobj.MallocObject]:
        """Objects in LFH blocks: type pointer, 16-aligned, not a back-end block start, and an
        LFH header (``UnusedBytes`` bit 0x80). Exactly 0x80 with ``ob_refcnt`` 0 is a freed
        block; a busy one must have ``size + unused`` on the 16-byte grid."""
        pats = {struct.pack("<Q", a): n for n, a in self.type_addr.items() if n in want}
        if not pats:
            return
        g, uo = heap.entry.length, heap.entry.unused
        for start, end in heap.ranges:
            for hit, pat in self.mem.reader.find_any(list(pats), start, end):
                obj = hit - self.ob_type
                if obj % g or obj in starts or obj in seen or (obj & ~(pool_size - 1)) in pool_bases:
                    continue
                raw = self.mem.read(obj - g, g + 64)
                if raw is None:
                    continue
                head, unused = raw[g:], raw[uo]
                t = self._typed(obj, head)
                if t is None or not unused & LFH_FLAG:
                    continue
                if unused == LFH_FLAG:
                    if t[2] != 0 or "free" not in states:
                        continue
                    o = self._live(obj, t, 0, head, limit, "ntheap/lfh")
                elif t[2] > 0 and (t[1] + (unused & 0x7F)) % g == 0 and "live" in states:
                    o = self._live(obj, t, t[1] + (unused & 0x7F), head, limit, "ntheap/lfh")
                else:
                    continue
                seen.add(obj)
                yield o

    def _merged_bytes(self, heap: NtHeap, p: int, obj: int, head: bytes, csz: int,
                      limit: int) -> Optional[mallocobj.MallocObject]:
        """A freed bytes object at the start of a free block that was merged with the block
        after it: accepted only if the old header of that next block still decodes exactly
        where the object's own block ended."""
        total = self._bytes_total(head)
        if total is None:
            return None
        own = mallocobj.req2size(total)
        if not own < csz or decode_old(heap, self.mem.read(p + own, heap.entry.length)) is None:
            return None
        return self._freed_bytes(obj, head, own, limit)

    def _inside(self, heap: NtHeap, p: int, csz: int, skip_to: int, want_str: bool, want_bytes: bool,
                known: Set[int], limit: int, seen: Set[int]) -> Iterator[mallocobj.MallocObject]:
        """Objects whose block was merged into the free block at ``p``: their old header
        (still encoded with the heap key, checksum intact) and their object header past the
        first 16 bytes survive."""
        g = heap.entry.length
        csz = min(csz, mallocobj.MAX_INSIDE)
        floor = mallocobj.req2size(mallocobj.SMALL_REQUEST_THRESHOLD + 1)
        q = max(skip_to, p + 2 * g) - p
        q += (-q) % g  # q: candidate object offset; its old header is at q - 16
        while q + 64 <= csz:
            span = min(mallocobj.BLOCK, csz - q)
            data = self._read_holes(p + q - g, span + g + 64)
            if data is None:
                q += span
                continue
            i, stop = g, g + span
            while i < stop and i + 64 <= len(data):
                h = decode_old(heap, data[i - g:i])
                if h is not None and h.size >= floor and q + i - 2 * g + h.size <= csz:
                    head = data[i:i + 64]
                    ot = struct.unpack_from("<Q", head, self.ob_type)[0]
                    if ot not in known or ot in self.type_addr.values():  # merged at once: type kept
                        obj = p + q + i - g
                        r = self._freed_str(obj, head, h.size, limit, strict=True) if want_str else None
                        if r is None and want_bytes:
                            r = self._freed_bytes(obj, head, h.size, limit)
                        if r is not None and obj not in seen:
                            seen.add(obj)
                            yield self._obj(r, "ntheap/coalesced", "structural (coalesced)")
                            i += max(g, (r.extent + g - 1) // g * g)
                            continue
                i += g
            q += i - g


def scan(mem: Mem, rt: RuntimeInfo, heaps: Sequence[NtHeap], ranges: Sequence[Tuple[int, int]],
         states: Set[str], types: Optional[Set[str]] = None,
         limit: int = mallocobj.MAX_SHOWN) -> Iterator[mallocobj.MallocObject]:
    if rt.offsets is None or rt.free_threaded or not heaps:
        return
    if types and not types & {"str", "bytes", "text"}:
        return
    lay = pymalloc.layout_for(rt)
    if lay is None:
        return
    pools = {p.address for p in pymalloc.iter_pools(mem, ranges, lay)}
    yield from NtHeapScanner(mem, rt, heaps).scan(states, types, pools, lay.pool_size, limit)
