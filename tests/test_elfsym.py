"""Synthetic ELF image: .dynsym lookup through DT_GNU_HASH and DT_HASH."""

import struct

import pytest

from pyforensics import offset_tables, runtime
from pyforensics.elfsym import DT_GNU_HASH, DT_HASH, ElfImage, gnu_hash, sysv_hash
from pyforensics.memory import BytesReader, Mem
from pyforensics.version import PyVersion

BASE = 0x7F12_3400_0000
SYMS = [b"", b"Py_Initialize", b"_PyRuntime", b"Py_Version"]  # index 0 is the null symbol
VALUES = [0, 0x1000, 0x50000, 0x2000]


def build_elf(use_gnu: bool) -> bytes:
    img = bytearray(0x60000)
    # ELF header
    img[0:16] = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    struct.pack_into("<HHIQQQIHHHHHH", img, 16, 3, 62, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    # PT_LOAD @0, PT_DYNAMIC @0x800
    struct.pack_into("<IIQQQQQQ", img, 64, 1, 5, 0, 0, 0, 0x60000, 0x60000, 0x1000)
    struct.pack_into("<IIQQQQQQ", img, 120, 2, 6, 0x800, 0x800, 0x800, 0x100, 0x100, 8)
    # strtab @0x900
    strtab = bytearray(b"\0")
    name_off = [0]
    for s in SYMS[1:]:
        name_off.append(len(strtab))
        strtab += s + b"\0"
    img[0x900 : 0x900 + len(strtab)] = strtab
    # symtab @0xA00 (shndx=1 => defined)
    for i, (off, val) in enumerate(zip(name_off, VALUES)):
        struct.pack_into("<IBBHQQ", img, 0xA00 + i * 24, off, 0x11, 0, 1 if i else 0, val, 8)
    # hash table @0xC00
    if use_gnu:
        nb, symoffset = 1, 1
        hdr = struct.pack("<IIII", nb, symoffset, 1, 6) + struct.pack("<Q", 0xFFFFFFFFFFFFFFFF)
        buckets = struct.pack("<I", 1)
        chain = b"".join(
            struct.pack("<I", (gnu_hash(s) & ~1) | (1 if i == len(SYMS) - 1 else 0))
            for i, s in enumerate(SYMS) if i >= symoffset
        )
        img[0xC00 : 0xC00 + len(hdr + buckets + chain)] = hdr + buckets + chain
        hash_tag = DT_GNU_HASH
    else:
        nbucket = 1
        nchain = len(SYMS)
        # one bucket -> chain 3 -> 2 -> 1 -> 0
        table = struct.pack("<II", nbucket, nchain) + struct.pack("<I", 3) + struct.pack("<4I", 0, 0, 1, 2)
        img[0xC00 : 0xC00 + len(table)] = table
        hash_tag = DT_HASH
    # dynamic @0x800 (relocated in place, as glibc does)
    dyn = [(hash_tag, BASE + 0xC00), (5, BASE + 0x900), (6, BASE + 0xA00), (0, 0)]
    for i, (t, v) in enumerate(dyn):
        struct.pack_into("<qQ", img, 0x800 + i * 16, t, v)
    # Py_Version value and a fake _PyRuntime region
    struct.pack_into("<Q", img, 0x2000, 0x030C03F0)
    return bytes(img)


@pytest.mark.parametrize("use_gnu", [True, False])
def test_lookup(use_gnu):
    mem = Mem(BytesReader({BASE: build_elf(use_gnu)}))
    elf = ElfImage(mem, BASE)
    assert elf.valid
    assert elf.lookup("_PyRuntime") == BASE + 0x50000
    assert elf.lookup("Py_Version") == BASE + 0x2000
    assert elf.lookup("does_not_exist") is None


def test_runtime_from_dynsym_312():
    mem = Mem(BytesReader({BASE: build_elf(True)}))
    maps = [runtime.Mapping(BASE, BASE + 0x60000, "/usr/lib/x86_64-linux-gnu/libpython3.12.so.1.0", True)]
    (rt,) = runtime.locate_runtimes(mem, maps)
    assert rt.method.startswith("dynsym") and rt.address == BASE + 0x50000
    assert str(rt.version) == "3.12.3"


def test_hash_functions():
    assert gnu_hash(b"") == 5381
    assert sysv_hash(b"printf") == 0x077905A6


# ---- interpreters whose file is not called python ----------------------------------

HEAP = 0x5555_0000_0000


def build_process(version: str, strings: bytes = b"", py_version: bool = True, wrong_back_pointer: bool = False):
    """A process image with ``_PyRuntime`` -> interpreter -> one thread, laid out by the bundled table."""
    ver = PyVersion(*(int(p) for p in version.split(".")))
    offs, _ = offset_tables.lookup(ver)
    img = bytearray(build_elf(True))
    struct.pack_into("<Q", img, 0x2000, ver.to_hex())
    if not py_version:  # up to 3.10 there is no Py_Version symbol
        at = img.index(b"Py_Version\0", 0x900)
        img[at : at + 10] = b"Xy_Version"
    img[0x3000 : 0x3000 + len(strings)] = strings
    interp, thread = HEAP + 0x1000, HEAP + 0x40000
    struct.pack_into("<Q", img, 0x50000 + offs["runtime_state"]["interpreters_head"], interp)
    heap = bytearray(0x50000)
    struct.pack_into("<Q", heap, interp - HEAP + offs["interpreter_state"]["threads_head"], thread)
    back = interp + 8 if wrong_back_pointer else interp
    struct.pack_into("<Q", heap, thread - HEAP + offs["thread_state"]["interp"], back)
    return Mem(BytesReader({BASE: bytes(img), HEAP: bytes(heap)}))


def maps_for(path):
    return [runtime.Mapping(BASE, BASE + 0x50000, path, False),
            runtime.Mapping(BASE + 0x50000, BASE + 0x60000, path, True),
            runtime.Mapping(HEAP, HEAP + 0x50000, "[heap]", True)]


@pytest.fixture(autouse=True)
def fresh_caches():
    runtime.reset_shared_symbols()
    yield
    runtime.reset_shared_symbols()


@pytest.mark.parametrize("path", ["/tmp/.x/kworker", "/usr/sbin/sshd (deleted)", "/memfd:x (deleted)"])
def test_renamed_interpreter_is_found_by_its_symbol(path):
    mem = build_process("3.12.3")
    assert runtime.locate_runtimes(mem, maps_for(path)) == []  # not by name
    (rt,) = runtime.runtime_by_content(mem, maps_for(path))
    assert str(rt.version) == "3.12.3" and rt.image == path and rt.address == BASE + 0x50000
    assert len(rt.interpreters[0].threads) == 1 and "found by content" in rt.note


@pytest.mark.parametrize("version", ["3.8.20", "3.9.25", "3.10.22"])
def test_renamed_interpreter_without_py_version(version):
    minor = version.rsplit(".", 1)[0]
    # The strings also name another version, as a real binary may.
    strings = b"\0" + version.encode() + b"\0/usr/lib/python" + minor.encode() + b"\0" + b"\x003.12.1\0"
    mem = build_process(version, strings, py_version=False)
    (rt,) = runtime.runtime_by_content(mem, maps_for("/tmp/svc"))
    assert str(rt.version) == version


def test_name_with_the_wrong_version_is_not_trusted():
    strings = b"\x003.9.25\0/usr/lib/python3.9\0"
    mem = build_process("3.9.25", strings, py_version=False)
    maps = maps_for("/usr/bin/python3.12")
    for found in (runtime.locate_runtimes(mem, maps), runtime.runtime_by_content(mem, maps)):
        (rt,) = found
        assert str(rt.version) == "3.9.25" and runtime.is_consistent(mem, rt)


def test_inconsistent_runtime_is_not_reported():
    mem = build_process("3.12.3", wrong_back_pointer=True)
    assert runtime.runtime_by_content(mem, maps_for("/tmp/svc")) == []


def test_ordinary_library_is_examined_once():
    img = bytearray(build_elf(True))
    at = img.index(b"_PyRuntime\0", 0x900)
    img[at : at + 10] = b"some_other"
    mem = Mem(BytesReader({BASE: bytes(img)}))
    maps = maps_for("/usr/lib/libz.so.1")
    assert runtime.runtime_by_content(mem, maps) == []
    # An unreadable image is left open, a readable one is remembered for the next process.
    assert runtime._interpreter_images(Mem(BytesReader({})), maps) == []
    assert len(runtime._NOT_PYTHON) == 1


def test_exports_tells_absent_from_unreadable():
    img = build_elf(True)
    elf = ElfImage(Mem(BytesReader({BASE: img})), BASE)
    assert elf.exports("_PyRuntime") is True and elf.exports("nope") is False
    elf = ElfImage(Mem(BytesReader({BASE: img[:0xC00]})), BASE)  # hash table not in memory
    assert elf.valid and elf.exports("_PyRuntime") is None
