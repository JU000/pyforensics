"""Dict reading and GC-list traversal for CPython 3.8-3.15 (default builds).

* ``DictReader.items(dict_addr)`` yields ``(key_ptr, value_ptr)`` for combined,
  unicode and split tables. Layouts come from the ``dict_keys`` table:
  entries start after the index table (``<=3.10``: ``dk_size * width``;
  ``3.11+``: ``1 << dk_log2_index_bytes``); split / inline values come from
  ``ma_values`` (``<=3.10`` a plain array, ``3.11+`` ``PyDictValues.values``).
* ``gc_objects(...)`` walks every GC list (generations + permanent) of an
  interpreter: list heads live in ``PyInterpreterState.gc`` (3.9+) or
  ``_PyRuntimeState.gc`` (3.8). Each node is a ``PyGC_Head`` directly before
  the object. Low pointer bits are flags and are masked. The FINALIZED bit
  (``_gc_prev & 1``) marks objects whose ``tp_finalize`` already ran.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterator, Optional, Tuple

from .memory import Mem, is_canonical_user_ptr
from .runtime import InterpreterInfo, RuntimeInfo

MAX_DICT_ENTRIES = 1 << 20
MAX_GC_OBJECTS = 4_000_000


class DictReader:
    def __init__(self, mem: Mem, rt: RuntimeInfo):
        self.mem = mem
        o = rt.offsets
        self.ok = o is not None and o.get("dict_keys", "dk_nentries") is not None
        if not self.ok:
            return
        g = lambda f: o.get("dict_keys", f)  # noqa: E731
        self.ma_keys, self.ma_values = o.get("dict_object", "ma_keys"), o.get("dict_object", "ma_values")
        self.ma_used = o.get("dict_object", "ma_used")
        self.nentries, self.indices = g("dk_nentries"), g("dk_indices")
        self.dk_size, self.log2_index_bytes, self.kind = g("dk_size"), g("dk_log2_index_bytes"), g("dk_kind")
        self.e_size, self.e_key, self.e_value = g("entry_size"), g("entry_key"), g("entry_value")
        self.u_size, self.u_key, self.u_value = g("unicode_entry_size"), g("unicode_entry_key"), g("unicode_entry_value")
        self.values_values = 0 if self.dk_size is not None else g("values_values")  # <=3.10: ma_values is a plain array

    def _layout(self, keys: int) -> Optional[Tuple[int, int, int, int, bool]]:
        """``(entries_addr, nentries, entry_size, key_off, is_unicode)`` of a keys object."""
        n = self.mem.i64(keys + self.nentries)
        if n is None or not 0 <= n <= MAX_DICT_ENTRIES:
            return None
        if self.dk_size is not None:  # <= 3.10
            size = self.mem.i64(keys + self.dk_size)
            if size is None or size <= 0 or size & (size - 1) or size > 1 << 26:
                return None
            width = 1 if size <= 0xFF else 2 if size <= 0xFFFF else 4 if size <= 0xFFFFFFFF else 8
            return keys + self.indices + size * width, n, self.e_size, self.e_key, False
        lib = self.mem.u8(keys + self.log2_index_bytes)
        kind = self.mem.u8(keys + self.kind)
        if lib is None or kind is None or lib > 40 or kind > 2:
            return None
        start = keys + self.indices + (1 << lib)
        if kind == 0:
            return start, n, self.e_size, self.e_key, False
        return start, n, self.u_size, self.u_key, True

    def items(self, d: int, limit: int = MAX_DICT_ENTRIES) -> Iterator[Tuple[int, int]]:
        if not self.ok or not is_canonical_user_ptr(d):
            return
        keys, values = self.mem.ptr(d + self.ma_keys), self.mem.ptr(d + self.ma_values)
        if not is_canonical_user_ptr(keys):
            return
        yield from self.keys_items(keys, values + self.values_values if values else None, limit)

    def keys_items(self, keys: int, values_array: Optional[int] = None,
                   limit: int = MAX_DICT_ENTRIES) -> Iterator[Tuple[int, int]]:
        """``(key, value)`` of a keys object; with ``values_array`` (the ``PyObject *[]``
        of a split table or of an object's inline values) values come from there,
        index for index with the keys' entries."""
        lay = self._layout(keys)
        if lay is None:
            return
        start, n, esize, koff, uni = lay
        n = min(n, limit)
        raw = self.mem.read(start, n * esize) if n else b""
        if raw is None:
            return
        voff = (self.u_value if uni else self.e_value)
        vals = None
        if values_array:
            vals = self.mem.read(values_array, 8 * n) if n else b""
            if vals is None:
                return
        for i in range(n):
            k = int.from_bytes(raw[i * esize + koff : i * esize + koff + 8], "little")
            if vals is not None:
                v = int.from_bytes(vals[8 * i : 8 * i + 8], "little")
            else:
                v = int.from_bytes(raw[i * esize + voff : i * esize + voff + 8], "little")
            if k and v:
                yield k, v


@dataclass
class GCObject:
    address: int  # the PyObject (just after its PyGC_Head)
    finalized: bool
    generation: str


def gc_list_heads(rt: RuntimeInfo, interp: InterpreterInfo) -> Iterator[Tuple[str, int]]:
    o = rt.offsets
    if o is None or o.get("gc_state", "generations") is None:
        return
    base = rt.address if o.get("gc_state", "in_runtime") else interp.address
    if base is None:
        return
    gens, size = o.get("gc_state", "generations"), o.get("gc_state", "generation_size")
    n = o.get("gc_state", "num_generations")
    if n is None or size is None:
        return
    for i in range(n):
        yield f"gen{i}", base + gens + i * size
    yield "permanent", base + o.get("gc_state", "permanent_generation")


def gc_objects(mem: Mem, rt: RuntimeInfo, interp: InterpreterInfo,
               limit: int = MAX_GC_OBJECTS) -> Iterator[GCObject]:
    """Every object on the interpreter's GC lists (bounded, cycle-safe)."""
    o = rt.offsets
    head_size = o.get("gc_object", "head_size")
    nxt, prv = o.get("gc_state", "gc_next"), o.get("gc_state", "gc_prev")
    fin_mask = o.get("gc_state", "prev_mask_finalized")
    if None in (head_size, nxt, prv, fin_mask):
        return
    seen = set()
    for gen, head in gc_list_heads(rt, interp):
        cur = (mem.ptr(head + nxt) or 0) & ~7
        while is_canonical_user_ptr(cur) and cur != head and cur not in seen and len(seen) < limit:
            seen.add(cur)
            prev = mem.ptr(cur + prv)
            yield GCObject(cur + head_size, bool(prev is not None and prev & fin_mask), gen)
            cur = (mem.ptr(cur + nxt) or 0) & ~7
