"""Recover CPython objects from freed pymalloc blocks (and dead free-list entries).

A pymalloc block freed by ``pymalloc_free`` keeps everything except its first
word, so ``ob_type`` and the payload remain. For plain objects the first word
is ``ob_refcnt``; GC-tracked objects (list, tuple, dict, function, instances
...) are allocated with a ``PyGC_Head`` (and, 3.11+, a managed-dict
pre-header) in front of the ``PyObject``, so the object header sits at
``head_size`` or ``head_size + managed_preheader`` inside the block and the
clobbered first word is ``gc_next`` - the object itself survives intact.

Objects parked on CPython's per-type free lists are still *allocated* blocks
whose ``ob_refcnt`` is 0 or was replaced by a link; they are reported as
``dead``. (Up to 3.12 the float free list links through ``ob_type`` itself, so
such floats cannot be typed and are not reported.)
"""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass
from typing import Iterator, List, Optional, Sequence, Set, Tuple

from . import pymalloc
from .memory import Mem, is_canonical_user_ptr
from .objects import Decoder, TypeResolver
from .runtime import RuntimeInfo

PAGE = 4096


@dataclass
class FreedObject:
    address: int  # address of the PyObject header (not of the pymalloc block)
    state: str  # free | virgin | dead | live
    size_class: int
    type_name: str
    builtin: bool
    preview: str
    header_offset: int = 0  # PyObject offset inside the block (GC head / pre-header)


def _refcnt_state(word: int) -> str:
    """Classify an allocated object's refcount word: live, or dead free-list entry."""
    if word == 0:
        return "dead"
    if is_canonical_user_ptr(word) and word >= 0x10000_0000:
        return "dead"  # a pointer (free-list link), not a reference count
    return "live"


class _FloatFreeListLink:
    """Up to 3.13 ``float_dealloc`` pushes floats on its free list by overwriting
    ``ob_type`` with the next entry (``Py_SET_TYPE(op, free_list)``); a full GC
    later returns them to pymalloc. Such blocks have no type pointer, but are still
    recognisable structurally: the ``ob_type`` word points to the start of another
    block in a pool of the same (float) size class, and ``ob_refcnt`` was 0
    (or is a pymalloc free link). ``ob_fval`` is intact."""

    def __init__(self, mem: Mem, rt: RuntimeInfo, ob_type: int, lay: pymalloc.PoolLayout):
        o = rt.offsets
        self.mem, self.ob_type, self.lay, self.pool_size = mem, ob_type, lay, lay.pool_size
        size = o.get("float_object", "size") if o else None
        self.fval = o.get("float_object", "ob_fval") if o else None
        self.bs = lay.round(size) if size else None
        self._pools: dict = {}

    def _float_pool(self, base: int) -> bool:
        if base not in self._pools:
            raw = self.mem.read(base, self.lay.overhead)
            pool = pymalloc.parse_pool_header(raw, base, self.lay) if raw else None
            self._pools[base] = pool is not None and pool.block_size == self.bs
        return self._pools[base]

    def value(self, blk: bytes, pstate: str) -> Optional[float]:
        if self.bs is None or self.fval is None or len(blk) != self.bs:
            return None
        if pstate == "used" and struct.unpack_from("<Q", blk, 0)[0] != 0:
            return None
        link = struct.unpack_from("<Q", blk, self.ob_type)[0]
        if not is_canonical_user_ptr(link):
            return None
        base = link & ~(self.pool_size - 1)
        rel = link - base - self.lay.overhead
        if rel < 0 or rel % self.bs or not self._float_pool(base):
            return None
        v = struct.unpack_from("<d", blk, self.fval)[0]
        return v if math.isfinite(v) else None


def header_offsets(rt: RuntimeInfo) -> List[int]:
    """Candidate PyObject offsets inside a pymalloc block, most common first."""
    o = rt.offsets
    out = [0]
    gc = o.get("gc_object", "head_size") if o else None
    if gc:
        out.append(gc)
        pre = o.get("gc_object", "managed_preheader")
        if pre:
            out.append(gc + pre)
    return out


def _read_pool(mem: Mem, pool: pymalloc.Pool) -> Tuple[bytes, Set[int]]:
    """Read a pool page by page; unreadable (never touched / paged out) pages are
    zero-filled and returned as a set of page indexes so only their blocks are skipped."""
    chunks, bad = [], set()
    for i in range(pool.pool_size // PAGE):
        data = mem.read(pool.address + i * PAGE, PAGE)
        if data is None:
            bad.add(i)
            data = bytes(PAGE)
        chunks.append(data)
    return b"".join(chunks), bad


def scan(
    mem: Mem,
    rt: RuntimeInfo,
    ranges: Sequence[Tuple[int, int]],
    states: Set[str] = frozenset({"free", "virgin", "dead"}),
    types: Optional[Set[str]] = None,
) -> Iterator[FreedObject]:
    if rt.offsets is None or rt.free_threaded:
        return
    resolver = TypeResolver(mem, rt)
    decoder = Decoder(mem, rt, resolver)
    ob_type = resolver.ob_type
    heads = header_offsets(rt)
    lay = pymalloc.layout_for(rt)
    if lay is None:
        return
    pool_size = lay.pool_size
    float_link = _FloatFreeListLink(mem, rt, ob_type, lay)
    for pool in pymalloc.iter_pools(mem, ranges, lay):
        raw, bad_pages = _read_pool(mem, pool)
        if len(bad_pages) * PAGE >= pool_size:
            continue
        free = pymalloc.free_list(mem, pool)
        virgin_from = pool.address + pool.nextoffset
        bs = pool.block_size
        for i in range(pool.nblocks):
            off = lay.overhead + i * bs
            if bad_pages and any(p in bad_pages for p in range(off // PAGE, (off + bs - 1) // PAGE + 1)):
                continue
            addr = pool.address + off
            blk = raw[off : off + bs]
            if addr in free:
                pstate = "free"
            elif addr >= virgin_from:
                pstate = "virgin"
            else:
                pstate = "used"
            tname = None
            for h in heads:
                if h + ob_type + 8 > bs:
                    break
                t_addr = struct.unpack_from("<Q", blk, h + ob_type)[0]
                tname = resolver.name(t_addr)
                if tname is not None:
                    break
            if tname is None:
                if types and "float" not in types:
                    continue
                fl = float_link.value(blk, pstate)
                state = pstate if pstate != "used" else "dead"
                if fl is not None and state in states:
                    yield FreedObject(addr, state, bs, "float", True, f"{fl!r} (free-list linked)", 0)
                continue
            state = pstate if pstate != "used" else _refcnt_state(struct.unpack_from("<Q", blk, h)[0])
            if state not in states or (types and tname not in types):
                continue
            yield FreedObject(addr + h, state, bs, tname, resolver.is_builtin(t_addr),
                              decoder.preview(addr + h, tname, blk[h:]), h)
