"""Look up exported (dynamic) symbols of an ELF image directly in process memory.

``_PyRuntime`` (3.7+) and ``Py_Version`` (3.11+) are exported from both libpython
and statically linked interpreters (extension modules link against them), so
they can be resolved without debug symbols: ELF header -> PT_DYNAMIC ->
DT_SYMTAB / DT_STRTAB / DT_GNU_HASH (or DT_HASH) -> lookup by name.
"""

from __future__ import annotations

import struct
from typing import Dict, Optional

from .memory import Mem

PT_LOAD, PT_DYNAMIC = 1, 2
DT_NULL, DT_HASH, DT_STRTAB, DT_SYMTAB, DT_STRSZ, DT_SYMENT = 0, 4, 5, 6, 10, 11
DT_GNU_HASH = 0x6FFFFEF5
SYM_SIZE = 24
MAX_DYN = 512


def gnu_hash(name: bytes) -> int:
    h = 5381
    for c in name:
        h = (h * 33 + c) & 0xFFFFFFFF
    return h


def sysv_hash(name: bytes) -> int:
    h = 0
    for c in name:
        h = ((h << 4) + c) & 0xFFFFFFFF
        g = h & 0xF0000000
        if g:
            h ^= g >> 24
        h &= ~g & 0xFFFFFFFF
    return h


class _WatchedMem:
    """Passes reads on and remembers whether one of them failed."""

    def __init__(self, mem: Mem):
        self._mem = mem
        self.missed = False

    def _note(self, value):
        self.missed |= value is None
        return value

    def read(self, addr: int, size: int):
        return self._note(self._mem.read(addr, size))

    def u32(self, addr: int):
        return self._note(self._mem.u32(addr))


class ElfImage:
    """An ELF64 little-endian image mapped at ``base`` (address of its first page)."""

    def __init__(self, mem: Mem, base: int):
        self.mem = mem
        self.base = base
        self.load_bias = 0
        self.dyn: Dict[int, int] = {}
        self.valid = self._parse()

    def _abs(self, value: int) -> int:
        # glibc's ld.so relocates most d_ptr entries in place; some loaders don't.
        return value if value >= self.base else value + self.load_bias

    def _parse(self) -> bool:
        hdr = self.mem.read(self.base, 64)
        if not hdr or hdr[:4] != b"\x7fELF" or hdr[4] != 2 or hdr[5] != 1:
            return False
        e_type = struct.unpack_from("<H", hdr, 16)[0]
        e_phoff, = struct.unpack_from("<Q", hdr, 32)
        e_phentsize, e_phnum = struct.unpack_from("<HH", hdr, 54)
        if e_phentsize != 56 or not 0 < e_phnum < 64:
            return False
        phdrs = self.mem.read(self.base + e_phoff, e_phentsize * e_phnum)
        if phdrs is None:
            return False
        first_load = None
        dynamic = None
        for i in range(e_phnum):
            p_type, _flags, _off, p_vaddr, _pa, _fs, p_memsz, _al = struct.unpack_from("<IIQQQQQQ", phdrs, i * 56)
            if p_type == PT_LOAD and first_load is None:
                first_load = p_vaddr
            elif p_type == PT_DYNAMIC:
                dynamic = (p_vaddr, p_memsz)
        if first_load is None or dynamic is None:
            return False
        # ET_DYN (PIE / shared object): addresses are relative; ET_EXEC: absolute.
        self.load_bias = self.base - (first_load & ~0xFFF) if e_type == 3 else 0
        dyn_addr = dynamic[0] + self.load_bias
        count = min(dynamic[1] // 16, MAX_DYN)
        raw = self.mem.read(dyn_addr, count * 16)
        if raw is None:
            return False
        for i in range(count):
            tag, val = struct.unpack_from("<qQ", raw, i * 16)
            if tag == DT_NULL:
                break
            self.dyn.setdefault(tag & 0xFFFFFFFFFFFFFFFF, val)
        return DT_SYMTAB in self.dyn and DT_STRTAB in self.dyn

    # ---- symbol access ------------------------------------------------
    def _sym(self, index: int):
        raw = self.mem.read(self._abs(self.dyn[DT_SYMTAB]) + index * SYM_SIZE, SYM_SIZE)
        if raw is None:
            return None
        return struct.unpack("<IBBHQQ", raw)  # name, info, other, shndx, value, size

    def _name_matches(self, st_name: int, name: bytes) -> bool:
        got = self.mem.read(self._abs(self.dyn[DT_STRTAB]) + st_name, len(name) + 1)
        return got == name + b"\x00"

    def lookup(self, name: str) -> Optional[int]:
        """Absolute address of a defined dynamic symbol, or ``None``."""
        if not self.valid:
            return None
        bname = name.encode()
        if DT_GNU_HASH in self.dyn:
            idx = self._lookup_gnu(bname)
        elif DT_HASH in self.dyn:
            idx = self._lookup_sysv(bname)
        else:
            return None
        if idx is None:
            return None
        sym = self._sym(idx)
        if sym is None or sym[3] == 0 or sym[4] == 0:  # undefined
            return None
        return sym[4] + self.load_bias

    def exports(self, name: str) -> Optional[bool]:
        """Whether the image defines ``name``; ``None`` when unreadable memory leaves it open."""
        if not self.valid:
            return None
        saved, self.mem = self.mem, _WatchedMem(self.mem)
        try:
            found, missed = self.lookup(name) is not None, self.mem.missed
        finally:
            self.mem = saved
        return True if found else None if missed else False

    def _lookup_gnu(self, name: bytes) -> Optional[int]:
        table = self._abs(self.dyn[DT_GNU_HASH])
        head = self.mem.read(table, 16)
        if head is None:
            return None
        nbuckets, symoffset, bloom_size, _shift = struct.unpack("<IIII", head)
        if not 0 < nbuckets < (1 << 20) or bloom_size > (1 << 20):
            return None
        h = gnu_hash(name)
        buckets = table + 16 + bloom_size * 8
        chains = buckets + nbuckets * 4
        idx = self.mem.u32(buckets + (h % nbuckets) * 4)
        if not idx or idx < symoffset:
            return None
        for _ in range(1 << 16):
            ch = self.mem.u32(chains + (idx - symoffset) * 4)
            if ch is None:
                return None
            if (ch | 1) == (h | 1):
                sym = self._sym(idx)
                if sym and self._name_matches(sym[0], name):
                    return idx
            if ch & 1:
                return None
            idx += 1
        return None

    def _lookup_sysv(self, name: bytes) -> Optional[int]:
        table = self._abs(self.dyn[DT_HASH])
        head = self.mem.read(table, 8)
        if head is None:
            return None
        nbucket, nchain = struct.unpack("<II", head)
        if not 0 < nbucket < (1 << 20):
            return None
        idx = self.mem.u32(table + 8 + (sysv_hash(name) % nbucket) * 4)
        seen = 0
        while idx and seen < nchain:
            sym = self._sym(idx)
            if sym and self._name_matches(sym[0], name):
                return idx
            idx = self.mem.u32(table + 8 + nbucket * 4 + idx * 4)
            seen += 1
        return None
