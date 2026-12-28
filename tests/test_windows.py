"""Windows support: path rules, pythonXY.dll names, PE export lookup, LLP64 thread ids."""

import struct

import pytest

from pyforensics import offset_tables, paths, runtime
from pyforensics.libpaths import lib_paths
from pyforensics.memory import BytesReader, Mem
from pyforensics.pesym import PeImage
from pyforensics.version import (PyVersion, free_threaded_from_image_path, is_python_image,
                                 version_from_image_path)

# ---------------------------------------------------------------- paths


def test_paths_kinds():
    assert paths.is_windows_path(r"C:\pyf\py313\python.exe")
    assert paths.is_windows_path(r"\pyf\py313\python313.dll")  # VAD file name: no drive
    assert not paths.is_windows_path("/usr/lib/python3.12/os.py")
    for p in ("/tmp/x.py", r"C:\x.py", r"\x.py"):
        assert paths.is_file_path(p)
    for p in ("<string>", "[heap]", "Anonymous Mapping", "", None):
        assert not paths.is_file_path(p)


def test_paths_split_and_norm():
    assert paths.basename(r"C:\pyf\py313\Lib\os.py") == "os.py"
    assert paths.basename("/usr/lib/python3.12/os.py") == "os.py"
    assert paths.dirname(r"\pyf\py313\python313.dll") == r"\pyf\py313"
    assert paths.dirname("/usr/bin/python3.12") == "/usr/bin"
    assert paths.norm(r"C:\Pyf\PY313\Lib\OS.py") == r"\pyf\py313\lib\os.py"
    assert paths.norm("C:/pyf/py313") == r"\pyf\py313"
    assert paths.norm("/Usr/Lib") == "/Usr/Lib"  # POSIX stays case-sensitive


def test_paths_under():
    # a co_filename with a drive is under a root taken from a VAD name (no drive), any case
    assert paths.under(r"C:\pyf\py313\Lib\json\__init__.py", [r"\pyf\py313\lib" + "\\"])
    assert not paths.under(r"C:\pyf\py3130\x.py", [r"\pyf\py313" + "\\"])
    assert paths.under("/usr/lib/python3.12/os.py", ["/usr/lib/python3.12/"])
    assert not paths.under("/usr/lib/python3.12/os.py", ["/USR/lib/python3.12/"])
    assert not paths.under(None, ["/"])


# ---------------------------------------------------------------- image names


def test_windows_image_names():
    assert is_python_image(r"\pyf\py313\python313.dll")
    assert is_python_image(r"C:\pyf\py313\python3.13t.exe")
    assert is_python_image(r"\pyf\py38\python.exe")
    assert not is_python_image(r"\pyf\py313\DLLs\_ctypes.pyd")
    assert not is_python_image(r"\Windows\System32\kernel32.dll")
    assert version_from_image_path(r"\pyf\py313\python313t.dll") == PyVersion(3, 13)
    assert version_from_image_path(r"\pyf\py38\python38.dll") == PyVersion(3, 8)
    assert free_threaded_from_image_path(r"\pyf\py313\python313t.dll")
    assert not free_threaded_from_image_path(r"\pyf\py313\python313.dll")
    # Linux rules are unchanged
    assert is_python_image("/usr/lib/x86_64-linux-gnu/libpython3.12.so.1.0")
    assert not is_python_image("/usr/lib/python3.12/lib-dynload/_ssl.cpython-312-x86_64-linux-gnu.so")


# ---------------------------------------------------------------- PE exports

BASE = 0x7FFA_1000_0000
EXPORTS = {b"Py_Version": 0x5000, b"_PyRuntime": 0x9000, b"PyBytes_Type": 0x6000}
EXP_DIR = 0x2000


def build_pe(forwarder: bool = False) -> bytearray:
    img = bytearray(0xA000)
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, 0x80)
    img[0x80:0x84] = b"PE\0\0"
    opt = 0x80 + 24
    img[opt:opt + 2] = b"\x0b\x02"  # PE32+
    names = sorted(EXPORTS) + ([b"Fwd"] if forwarder else [])
    n = len(names)
    a_funcs, a_names, a_ords, strs = EXP_DIR + 0x40, EXP_DIR + 0x80, EXP_DIR + 0xC0, EXP_DIR + 0x100
    size = 0x400
    struct.pack_into("<II", img, opt + 112, EXP_DIR, size)
    struct.pack_into("<IIIII", img, EXP_DIR + 20, n, n, a_funcs, a_names, a_ords)
    off = strs
    for i, name in enumerate(names):
        struct.pack_into("<I", img, a_names + 4 * i, off)
        img[off:off + len(name) + 1] = name + b"\0"
        off += len(name) + 1
        struct.pack_into("<H", img, a_ords + 2 * i, i)
        target = EXPORTS.get(name, EXP_DIR + 0x300)  # a forwarder points inside the directory
        struct.pack_into("<I", img, a_funcs + 4 * i, target)
    return img


def test_pe_exports():
    pe = PeImage(Mem(BytesReader({BASE: bytes(build_pe(forwarder=True))})), BASE)
    assert pe.valid
    for name, rva in EXPORTS.items():
        assert pe.lookup(name.decode()) == BASE + rva
    assert pe.lookup("Fwd") is None  # forwarded export ignored
    assert pe.lookup("missing") is None


def test_pe_exports_page_by_page():
    # every page of the image is a separate segment, so no multi-page read can succeed
    img = bytes(build_pe())
    pages = {BASE + o: img[o:o + 0x1000] for o in range(0, len(img), 0x1000)}
    pe = PeImage(Mem(BytesReader(pages)), BASE)
    assert pe.lookup("_PyRuntime") == BASE + 0x9000


def test_not_pe():
    mem = Mem(BytesReader({BASE: b"\x7fELF" + b"\0" * 0x100}))
    assert not PeImage.is_pe(mem, BASE)
    assert not PeImage(mem, BASE).valid


def test_shared_symbols_from_other_process():
    runtime.reset_shared_symbols()
    try:
        img = bytes(build_pe())
        full = PeImage(Mem(BytesReader({BASE: img})), BASE)
        runtime.add_symbol_source(r"\pyf\py312\python312.dll", BASE, full)
        # this process has only the headers resident, not the export directory pages
        partial = Mem(BytesReader({BASE: img[:0x1000]}))
        syms = runtime.image_symbols(partial, BASE, r"\pyf\py312\python312.dll")
        assert syms.lookup("Py_Version") == BASE + 0x5000
    finally:
        runtime.reset_shared_symbols()


# ---------------------------------------------------------------- tables and thread ids


def test_windows_tables_and_tid_width():
    assert offset_tables.available("windows")
    offs, _ = offset_tables.lookup(PyVersion(3, 12, 3), platform="windows")
    lin, _ = offset_tables.lookup(PyVersion(3, 12, 3))
    ts_w, ts_l = offs["thread_state"], lin["thread_state"]
    assert runtime._tid_width(ts_w, "thread_id", "windows") == 4  # unsigned long, LLP64
    assert runtime._tid_width(ts_l, "thread_id", "linux") == 8
    # fields after thread_id move up on Windows
    assert ts_w["native_thread_id"] < ts_l["native_thread_id"]
    # without a _size entry the platform default applies
    assert runtime._tid_width({}, "thread_id", "windows") == 4
    assert runtime._tid_width({}, "thread_id", "linux") == 8


def test_windows_lib_tiers():
    ver = PyVersion(3, 12, 3)
    offs, _ = offset_tables.lookup(ver, platform="windows")
    rt = runtime.RuntimeInfo(address=None, version=ver, free_threaded=False, method="t", offsets=offs,
                             image=r"\pyf\py312\python312.dll", platform="windows")
    lp = lib_paths(Mem(BytesReader({})), rt)
    assert lp.tier(r"C:\pyf\py312\Lib\json\__init__.py") == "stdlib"
    assert lp.tier(r"C:\PYF\py312\lib\os.py") == "stdlib"
    assert lp.tier(r"C:\pyf\py312\Lib\site-packages\pip\__init__.py") == "site"
    assert lp.tier(r"C:\Users\jj\x.py") is None
    assert lp.tier("<string>") is None


# ---------------------------------------------------------------- freed-source scan (found on the Windows dump)


def test_read_padded_fills_missing_pages():
    base = 0x2000_0000
    mem = Mem(BytesReader({base: b"A" * 0x1000, base + 0x2000: b"C" * 0x1000}))
    assert mem.read(base, 0x3000) is None  # all-or-nothing read fails on the missing page
    data = mem.read_padded(base, 0x3000)
    assert data == b"A" * 0x1000 + bytes(0x1000) + b"C" * 0x1000
    assert mem.read_padded(base + 0x10000, 0x1000) is None


def test_looks_like_source_rejects_data_literals():
    from pyforensics.remotedebug import _looks_like_source

    script = (b"import __main__\r\n# marker\r\n__main__.PYF_FAKE_C2 = 'http://c2.invalid/x'\r\n"
              b"open('C:\\\\pyf\\\\run/done', 'w').write('ok')\r\n")
    assert _looks_like_source(script)
    assert _looks_like_source(b"print('hello from a fake injected script')\n")
    # truth records and other JSON lines parse as Python expressions, but are data
    assert not _looks_like_source(b'{"pid": 4232, "name": "py314", "hooks": [], "ok": true}\n')
    assert not _looks_like_source(b'[1, 2, -3.5, "x", null, false]\n[4]\n')


# ---- interpreters whose DLL is not called pythonXY.dll ----------------------
DLL, HEAP = 0x7FFA10000000, 0x20000000000


def build_dll(version: str, exports: bool = True, section: bool = False, stated: str = "", name=b"python39.dll"):
    """A 2 MiB PE image: _PyRuntime in a writable section -> interpreter -> one thread."""
    ver = PyVersion(*(int(p) for p in version.split(".")))
    offs, _ = offset_tables.lookup(ver, "windows")
    img = bytearray(0x200000)
    img[:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, 0x80)
    img[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH", img, 0x84, 0x8664, 2)
    struct.pack_into("<H", img, 0x94, 240)
    struct.pack_into("<H", img, 0x98, 0x20B)
    struct.pack_into("<II", img, 0x98 + 112, 0x3000, 0x1000)
    for i, (sec, rva, size, flags) in enumerate(((b".rdata", 0x3000, 0x2000, 0x40000040),
                                                 (b"PyRuntim" if section else b".data", 0x10000, 0x40000, 0xC0000040))):
        struct.pack_into("<8sII", img, 0x188 + 40 * i, sec, size, rva)
        struct.pack_into("<I", img, 0x188 + 40 * i + 36, flags)
    rt = 0x10000 if section else 0x12340
    names = sorted([b"PyAaa", b"PyZzz", b"_PyZ"] + ([b"_PyRuntime"] if exports else []))
    struct.pack_into("<IIIIIII", img, 0x3000 + 12, 0x3800, 1, len(names), len(names), 0x3100, 0x3200, 0x3300)
    img[0x3800:0x3800 + len(name)] = name
    for i, n in enumerate(names):
        struct.pack_into("<I", img, 0x3100 + 4 * i, rt if n == b"_PyRuntime" else 0x100)
        struct.pack_into("<I", img, 0x3200 + 4 * i, 0x3900 + 0x20 * i)
        struct.pack_into("<H", img, 0x3300 + 2 * i, i)
        img[0x3900 + 0x20 * i:0x3900 + 0x20 * i + len(n)] = n
    text = b"\0" + (stated or version).encode() + b"\0"
    img[0x4000:0x4000 + len(text)] = text
    interp, thread = HEAP + 0x1000, HEAP + 0x40000
    struct.pack_into("<Q", img, 0x10008, HEAP + 0x20000)  # another heap pointer, before the runtime
    struct.pack_into("<Q", img, rt + offs["runtime_state"]["interpreters_head"], interp)
    heap = bytearray(0x50000)
    struct.pack_into("<Q", heap, 0x1000 + offs["interpreter_state"]["threads_head"], thread)
    struct.pack_into("<Q", heap, 0x40000 + offs["thread_state"]["interp"], interp)
    return bytes(img), {HEAP: bytes(heap)}, DLL + rt


def process(img: bytes, heap: dict, missing: tuple = ()):
    pages = {DLL + a: img[a:a + 0x1000] for a in range(0, len(img), 0x1000) if a not in missing}
    return Mem(PagedReader({**pages, **heap}))


class PagedReader(BytesReader):
    """Reads across pages that are neighbours, as a process layer does."""

    def read(self, addr, size):
        out = b""
        while size > 0:
            step = min(size, 0x1000 - (addr & 0xFFF))
            part = super().read(addr, step)
            if part is None:
                return None
            out, addr, size = out + part, addr + step, size - step
        return out


def dll_maps(path):
    return [runtime.Mapping(DLL, DLL + 0x200000, path, True), runtime.Mapping(HEAP, HEAP + 0x50000, None, True)]


@pytest.fixture
def fresh():
    runtime.reset_shared_symbols()
    yield
    runtime.reset_shared_symbols()


@pytest.mark.parametrize("version", ["3.8.10", "3.9.13", "3.10.11"])
@pytest.mark.parametrize("path", ["\\Temp\\updsvc39.dll", "\\Temp\\python312.dll", None])
def test_renamed_dll_is_found_by_its_export(fresh, version, path):
    img, heap, address = build_dll(version)
    mem = process(img, heap)
    (rt,) = runtime.runtime_by_content(mem, dll_maps(path), "windows")
    assert rt.address == address and str(rt.version) == version and rt.image == path
    assert ("private memory" in rt.note) == (path is None)


def test_dll_named_after_the_neighbouring_version(fresh):
    img, heap, address = build_dll("3.9.13")
    (rt,) = runtime.locate_runtimes(process(img, heap), dll_maps("\\Temp\\python38.dll"), platform="windows")
    assert rt.address == address and str(rt.version) == "3.9.13"


def test_renamed_dll_is_found_by_its_section(fresh):
    img, heap, address = build_dll("3.10.11", exports=False, section=True)
    (rt,) = runtime.runtime_by_content(process(img, heap, missing=(0x3000,)), dll_maps("\\Temp\\a.dll"), "windows")
    assert rt.address == address and str(rt.version) == "3.10.11"


def test_renamed_dll_is_found_by_its_structure(fresh):
    img, heap, address = build_dll("3.9.13")
    mem = process(img, heap, missing=(0x3000,))  # the export directory is not in memory
    assert PeImage(mem, DLL).exports("_PyRuntime") is None
    (rt,) = runtime.runtime_by_content(mem, dll_maps("\\Temp\\a.dll"), "windows")
    assert rt.address == address and rt.method == "structure+table" and "does not tell" in rt.note
    (rt,) = runtime.runtime_by_content(mem, dll_maps("\\py39\\python39.dll"), "windows")
    assert rt.address == address and "symbols are not in memory" in rt.note


def test_export_pages_of_another_process_are_used(fresh):
    img, heap, address = build_dll("3.9.13")
    full = PeImage(process(img, heap), DLL)
    prepare = lambda path, base: runtime.add_symbol_source(path, base, full)  # noqa: E731
    (rt,) = runtime.runtime_by_content(process(img, heap, missing=(0x3000,)), dll_maps("\\Temp\\a.dll"),
                                       "windows", prepare)
    assert rt.address == address and rt.method == "exports+table"


def test_ordinary_dll_is_examined_once(fresh):
    img, heap, _ = build_dll("3.9.13", exports=False)
    maps = dll_maps("\\Windows\\System32\\shell32.dll")
    assert PeImage(process(img, heap), DLL).exports("_PyRuntime") is False
    assert runtime.runtime_by_content(process(img, heap), maps, "windows") == []
    assert len(runtime._NOT_PYTHON) == 1


def test_dll_that_only_mentions_a_version_is_not_reported(fresh):
    img, _, _ = build_dll("3.9.13")
    maps = dll_maps("\\Temp\\a.dll")
    assert runtime.runtime_by_content(process(img, {HEAP: bytes(0x50000)}, missing=(0x3000,)), maps, "windows") == []


def build_types(version: str, spoof: bool = False):
    """The DLL of build_dll with static types: type, dict, tuple and str (and a second "str" to be ambiguous)."""
    ver = PyVersion(*(int(p) for p in version.split(".")))
    offs, _ = offset_tables.lookup(ver, "windows")
    img, heap, _ = build_dll(version)
    img, mem_heap = bytearray(img), bytearray(heap[HEAP])
    ob_type, tp, item = offs["pyobject"]["ob_type"], offs["type_object"], offs["tuple_object"]["ob_item"]
    where = {n: DLL + 0x20000 + 0x400 * i for i, n in enumerate(("type", "dict", "tuple", "str", "str2"))}
    for i, (n, at) in enumerate(where.items()):
        mro, text, off = HEAP + 0x5000 + 0x100 * i, 0x4800 + 0x20 * i, at - DLL
        name = n if n != "str2" else "str" if spoof else "own"
        img[text:text + len(name) + 1] = name.encode() + b"\0"
        struct.pack_into("<Q", img, off + ob_type, where["type"])
        struct.pack_into("<Q", img, off + tp["tp_name"], DLL + text)
        struct.pack_into("<Q", img, off + tp["tp_mro"], mro)
        struct.pack_into("<Q", mem_heap, mro - HEAP + item, at)
    builtins = HEAP + 0x8000
    struct.pack_into("<Q", mem_heap, 0x8000 + ob_type, where["dict"])
    struct.pack_into("<Q", mem_heap, 0x1000 + offs["interpreter_state"]["builtins"], builtins)
    return bytes(img), {HEAP: bytes(mem_heap)}, where


@pytest.mark.parametrize("version", ["3.8.10", "3.10.11", "3.12.10"])
def test_types_are_found_without_exports(fresh, version):
    img, heap, where = build_types(version)
    mem = process(img, heap, missing=(0x3000,))
    (rt,) = runtime.runtime_by_content(mem, dll_maps("\\Temp\\a.dll"), "windows")
    assert rt.resolve_symbol(mem, "PyType_Type") == where["type"]
    assert rt.resolve_symbol(mem, "PyDict_Type") == where["dict"]
    assert rt.resolve_symbol(mem, "PyUnicode_Type") == where["str"]
    assert rt.resolve_symbol(mem, "PyCode_Type") is None


def test_two_types_with_one_name_are_not_used(fresh):
    img, heap, where = build_types("3.9.13", spoof=True)
    mem = process(img, heap, missing=(0x3000,))
    (rt,) = runtime.runtime_by_content(mem, dll_maps("\\Temp\\a.dll"), "windows")
    assert rt.resolve_symbol(mem, "PyUnicode_Type") is None
    assert rt.resolve_symbol(mem, "PyTuple_Type") == where["tuple"]
