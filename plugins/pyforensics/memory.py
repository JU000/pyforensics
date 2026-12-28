"""Minimal memory-reader abstraction.

Core parsing code only talks to a ``Reader`` (read bytes / find a pattern) and
the ``Mem`` helper on top of it. Read failures (unmapped or paged-out memory)
return ``None`` instead of raising, so callers can skip and keep going.
"""

from __future__ import annotations

import struct
from typing import Dict, Iterator, Optional, Protocol, Sequence, Tuple


class Reader(Protocol):
    def read(self, addr: int, size: int) -> Optional[bytes]:
        """Return exactly ``size`` bytes at ``addr`` or ``None`` if any byte is unreadable."""

    def find_all(self, pattern: bytes, start: int, end: int) -> Iterator[int]:
        """Yield addresses in ``[start, end)`` where ``pattern`` begins (readable memory only)."""

    def find_any(self, patterns: Sequence[bytes], start: int, end: int) -> Iterator[Tuple[int, bytes]]:
        """Yield ``(address, pattern)`` for every occurrence of any of ``patterns``."""


class BytesReader:
    """Reader over a sparse set of ``{base_address: bytes}`` segments (used by tests)."""

    def __init__(self, segments: Optional[Dict[int, bytes]] = None):
        self.segments: Dict[int, bytes] = dict(segments or {})

    def add(self, base: int, data: bytes) -> None:
        self.segments[base] = bytes(data)

    def _locate(self, addr: int) -> Optional[Tuple[int, bytes]]:
        for base, data in self.segments.items():
            if base <= addr < base + len(data):
                return base, data
        return None

    def read(self, addr: int, size: int) -> Optional[bytes]:
        if size < 0:
            return None
        hit = self._locate(addr)
        if hit is None:
            return None
        base, data = hit
        off = addr - base
        if off + size > len(data):
            return None
        return data[off : off + size]

    def find_all(self, pattern: bytes, start: int, end: int) -> Iterator[int]:
        for base, data in sorted(self.segments.items()):
            lo = max(start, base)
            hi = min(end, base + len(data))
            if lo >= hi:
                continue
            chunk = data[lo - base : hi - base]
            i = chunk.find(pattern)
            while i != -1:
                yield lo + i
                i = chunk.find(pattern, i + 1)

    def find_any(self, patterns: Sequence[bytes], start: int, end: int) -> Iterator[Tuple[int, bytes]]:
        hits = [(a, p) for p in set(patterns) for a in self.find_all(p, start, end)]
        yield from sorted(hits)


class VolLayerReader:
    """Reader backed by a Volatility 3 translation layer (e.g. a process layer)."""

    def __init__(self, context, layer_name: str):
        from volatility3.framework import exceptions  # local import: keep core Volatility-free

        self._exc = exceptions.InvalidAddressException
        self.context = context
        self.layer_name = layer_name
        self.layer = context.layers[layer_name]

    def read(self, addr: int, size: int) -> Optional[bytes]:
        if size <= 0 or addr < 0:
            return None
        try:
            return self.layer.read(addr, size, pad=False)
        except self._exc:
            return None
        except Exception:  # noqa: BLE001 - corrupted structures must never kill a plugin
            return None

    def find_all(self, pattern: bytes, start: int, end: int) -> Iterator[int]:
        from volatility3.framework.layers import scanners

        if end <= start:
            return
        try:
            yield from self.layer.scan(
                context=self.context,
                scanner=scanners.BytesScanner(pattern),
                sections=[(start, end - start)],
            )
        except self._exc:
            return

    def find_any(self, patterns: Sequence[bytes], start: int, end: int) -> Iterator[Tuple[int, bytes]]:
        from volatility3.framework.layers import scanners

        if end <= start or not patterns:
            return
        try:
            yield from self.layer.scan(
                context=self.context,
                scanner=scanners.MultiStringScanner(list(set(patterns))),
                sections=[(start, end - start)],
            )
        except self._exc:
            return


class Mem:
    """Typed little-endian accessors (x86-64 / AArch64 LP64) over a ``Reader``."""

    def __init__(self, reader: Reader, pointer_size: int = 8):
        self.reader = reader
        self.pointer_size = pointer_size

    def read(self, addr: int, size: int) -> Optional[bytes]:
        return self.reader.read(addr, size)

    def _unpack(self, fmt: str, addr: int) -> Optional[int]:
        size = struct.calcsize(fmt)
        data = self.reader.read(addr, size)
        if data is None:
            return None
        return struct.unpack(fmt, data)[0]

    def u8(self, addr: int) -> Optional[int]:
        return self._unpack("<B", addr)

    def i32(self, addr: int) -> Optional[int]:
        return self._unpack("<i", addr)

    def u32(self, addr: int) -> Optional[int]:
        return self._unpack("<I", addr)

    def i64(self, addr: int) -> Optional[int]:
        return self._unpack("<q", addr)

    def u64(self, addr: int) -> Optional[int]:
        return self._unpack("<Q", addr)

    def ptr(self, addr: int) -> Optional[int]:
        return self.u64(addr) if self.pointer_size == 8 else self.u32(addr)

    def read_padded(self, addr: int, size: int) -> Optional[bytes]:
        """``size`` bytes with unreadable pages zero-filled (None if no page is readable).
        A pymalloc pool spans several pages, and untouched or paged-out ones are common,
        especially on Windows, so an all-or-nothing read would drop the whole pool."""
        data = self.reader.read(addr, size)
        if data is not None:
            return data
        out = bytearray()
        cur, end, any_ok = addr, addr + size, False
        while cur < end:
            step = min(end - cur, 0x1000 - (cur & 0xFFF))
            chunk = self.reader.read(cur, step)
            if chunk is None:
                chunk = bytes(step)
            else:
                any_ok = True
            out += chunk
            cur += step
        return bytes(out) if any_ok else None

    def cstring(self, addr: int, max_len: int = 256, strict: bool = False) -> Optional[bytes]:
        """NUL-terminated string; reads page-wise so a string near a page end still works.
        A string cut off by an unreadable page is returned as far as it was read, unless
        ``strict``: then only a string whose terminating NUL was read is returned."""
        out = bytearray()
        cur = addr
        while len(out) < max_len:
            step = min(max_len - len(out), 0x1000 - (cur & 0xFFF))
            data = self.reader.read(cur, step)
            if data is None:
                return bytes(out) if out and not strict else None
            nul = data.find(b"\x00")
            if nul != -1:
                out += data[:nul]
                return bytes(out)
            out += data
            cur += step
        return None if strict else bytes(out)


def is_canonical_user_ptr(value: Optional[int]) -> bool:
    """Plausible x86-64 user-space pointer (non-NULL, below the canonical hole, 8-aligned)."""
    return value is not None and 0x1000 <= value < 0x0000_8000_0000_0000 and value % 8 == 0
