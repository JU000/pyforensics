"""Exported symbols of a loaded PE image (pythonXY.dll), read from process memory.

The Windows counterpart of ``elfsym.ElfImage``: ``PyAPI_DATA`` / ``PyAPI_FUNC`` symbols
(``_PyRuntime``, ``Py_Version``, ``PyBytes_Type``...) are in the DLL's export directory.
Only the in-memory image is used (no file on disk, no PDB). Forwarded exports (an RVA
inside the export directory) are ignored.

``_PyRuntime`` also has a section of its own from 3.10 on (``PyRuntime``, cut to 8 characters in
the section table), so it is found where the export directory is not in memory, or was left out.
"""

from __future__ import annotations

import struct
from typing import Dict, List, Optional, Tuple

from .memory import Mem

MAX_NAMES = 1 << 16
DIR_EXPORT = 0
SCN_MEM_WRITE = 0x80000000
RUNTIME_SYMBOL, RUNTIME_SECTION = "_PyRuntime", b"PyRuntim"


class PeImage:
    """Export table of the PE image mapped at ``base``."""

    def __init__(self, mem: Mem, base: int):
        self.mem = mem
        self.base = base
        self._names: Optional[Dict[bytes, int]] = None
        self._dir = (0, 0)
        self.valid = self._parse()

    @staticmethod
    def is_pe(mem: Mem, base: int) -> bool:
        head = mem.read(base, 0x40)
        if not head or head[:2] != b"MZ":
            return False
        e = struct.unpack_from("<I", head, 0x3C)[0]
        return 0 < e < 0x1000 and mem.read(base + e, 4) == b"PE\0\0"

    def _parse(self) -> bool:
        if not self.is_pe(self.mem, self.base):
            return False
        e = self.mem.u32(self.base + 0x3C)
        opt = self.base + e + 24
        magic = self.mem.read(opt, 2)
        if magic == b"\x0b\x02":  # PE32+
            ddir = opt + 112
        elif magic == b"\x0b\x01":  # PE32
            ddir = opt + 96
        else:
            return False
        raw = self.mem.read(ddir + 8 * DIR_EXPORT, 8)
        if raw is None:
            return False
        rva, size = struct.unpack("<II", raw)
        if not rva or not size:
            return False
        self._dir = (rva, size)
        return True

    def sections(self) -> List[Tuple[bytes, int, int, bool]]:
        """(name, address, size, writable) of every section, from the header page."""
        if not self.is_pe(self.mem, self.base):
            return []
        nt = self.base + self.mem.u32(self.base + 0x3C)
        count, opt_size = self.mem.read(nt + 6, 2), self.mem.read(nt + 20, 2)
        if count is None or opt_size is None:
            return []
        table, out = nt + 24 + int.from_bytes(opt_size, "little"), []
        for i in range(min(int.from_bytes(count, "little"), 96)):
            raw = self.mem.read(table + 40 * i, 40)
            if raw is None:
                break
            size, rva = struct.unpack_from("<II", raw, 8)
            writable = bool(struct.unpack_from("<I", raw, 36)[0] & SCN_MEM_WRITE)
            out.append((raw[:8].rstrip(b"\0"), self.base + rva, size, writable))
        return out

    def exports(self, name: str) -> Optional[bool]:
        """Is ``name`` exported? None when a page needed for the answer is not readable. The name
        table is sorted, so this reads a few entries only (as the Windows loader does)."""
        if not self.valid:
            return False if self.is_pe(self.mem, self.base) else None
        hdr = self.mem.read(self.base + self._dir[0], 40)
        if hdr is None:
            return None
        n_names, _, a_names = struct.unpack_from("<III", hdr, 24)
        if n_names > MAX_NAMES:
            return None
        want, lo, hi = name.encode(), 0, n_names
        while lo < hi:
            mid = (lo + hi) // 2
            rva = self.mem.u32(self.base + a_names + 4 * mid)
            got = self.mem.cstring(self.base + rva, 512, strict=True) if rva else None
            if got is None:
                return None
            if got == want:
                return True
            lo, hi = (mid + 1, hi) if got < want else (lo, mid)
        return False

    def _load(self) -> Dict[bytes, int]:
        if self._names is not None:
            return self._names
        self._names = {}
        rva, size = self._dir
        hdr = self.mem.read_padded(self.base + rva, 40)
        if hdr is None:
            return self._names
        n_funcs, n_names, a_funcs, a_names, a_ords = struct.unpack_from("<IIIII", hdr, 20)
        if not 0 < n_names <= MAX_NAMES or n_funcs > MAX_NAMES:
            return self._names
        # Page by page: in a given process only some pages of a shared DLL are resident,
        # so keep every entry whose name, ordinal and address are readable.
        names = self._read_sparse(self.base + a_names, 4 * n_names)
        ords = self._read_sparse(self.base + a_ords, 2 * n_names)
        funcs = self._read_sparse(self.base + a_funcs, 4 * n_funcs)
        for i in range(n_names):
            name_rva = self._field(names, 4 * i, "<I")
            ordinal = self._field(ords, 2 * i, "<H")
            if name_rva is None or ordinal is None or ordinal >= n_funcs:
                continue
            target = self._field(funcs, 4 * ordinal, "<I")
            if not target or rva <= target < rva + size:  # unreadable, or a forwarder string
                continue
            # strict: a name cut off by a missing page ("_PyRuntime" of "_PyRuntime_Initialize")
            # must not stand in for the real export
            name = self.mem.cstring(self.base + name_rva, 128, strict=True)
            if name and name not in self._names:
                self._names[name] = self.base + target
        return self._names

    def _read_sparse(self, addr: int, size: int) -> Dict[int, bytes]:
        """{page offset: bytes} of the readable pages of ``[addr, addr + size)``."""
        out, off = {}, 0
        while off < size:
            step = min(size - off, 0x1000 - ((addr + off) & 0xFFF))
            data = self.mem.read(addr + off, step)
            if data is not None:
                out[off] = data
            off += step
        return out

    @staticmethod
    def _field(chunks: Dict[int, bytes], off: int, fmt: str) -> Optional[int]:
        n = struct.calcsize(fmt)
        for start, data in chunks.items():
            if start <= off and off + n <= start + len(data):
                return struct.unpack_from(fmt, data, off - start)[0]
        return None

    def lookup(self, name: str) -> Optional[int]:
        addr = self._load().get(name.encode()) if self.valid else None
        if addr is None and name == RUNTIME_SYMBOL:
            addr = next((start for sec, start, *_ in self.sections() if sec == RUNTIME_SECTION), None)
        return addr
