"""Synthetic-memory tests for _Py_DebugOffsets parsing and runtime walking."""

import struct

import pytest

from pyforensics import debug_offsets, runtime
from pyforensics.memory import BytesReader, Mem
from pyforensics.version import PyVersion, is_python_image, version_from_image_path

DATA_BASE = 0x7F00_0010_0000  # writable .data mapping of libpython
HEAP_BASE = 0x5555_0000_0000

# Made-up but self-consistent offsets (the walker must only use these values).
OFFS = {
    "runtime_state": {"size": 0x1000, "finalizing": 0x300, "interpreters_head": 0x328},
    "interpreter_state": {
        "size": 0x800, "id": 0x10, "next": 0x8, "threads_head": 0x48, "threads_main": 0x50,
        "gc": 0x100, "imports_modules": 0x200, "sysdict": 0x208, "builtins": 0x210,
    },
    "thread_state": {
        "size": 0x400, "prev": 0x0, "next": 0x8, "interp": 0x10, "current_frame": 0x48,
        "thread_id": 0x90, "native_thread_id": 0x98, "datastack_chunk": 0xA0, "status": 0x20,
    },
    "debugger_support": {
        "eval_breaker": 0x18, "remote_debugger_support": 0x180, "remote_debugging_enabled": 0x700,
        "debugger_pending_call": 0x0, "debugger_script_path": 0x4, "debugger_script_path_size": 512,
    },
}


# Every other struct gets a plausible non-zero size, as real builds do.
for _minor_spec in debug_offsets.SPECS.values():
    for _name, _fields in _minor_spec:
        if "size" in _fields:
            OFFS.setdefault(_name, {}).setdefault("size", 0x50)


def _put(buf: bytearray, off: int, fmt: str, value) -> None:
    struct.pack_into(fmt, buf, off, value)


def build_314_image(script=b"/tmp/inj_abc.py", pending=0):
    ver = PyVersion(3, 14, 0)
    data = bytearray(0x2000)
    rt_off = 0x40  # _PyRuntime inside .data
    rt = DATA_BASE + rt_off
    data[rt_off : rt_off + 0x400] = debug_offsets.build(ver, False, OFFS).ljust(0x400, b"\0")[:0x400]
    interp = HEAP_BASE + 0x1000
    t1 = HEAP_BASE + 0x3000
    t2 = HEAP_BASE + 0x3800
    _put(data, rt_off + OFFS["runtime_state"]["interpreters_head"], "<Q", interp)

    heap = bytearray(0x5000)
    io = 0x1000
    _put(heap, io + OFFS["interpreter_state"]["id"], "<q", 0)
    _put(heap, io + OFFS["interpreter_state"]["next"], "<Q", 0)
    _put(heap, io + OFFS["interpreter_state"]["threads_head"], "<Q", t1)
    _put(heap, io + OFFS["interpreter_state"]["imports_modules"], "<Q", HEAP_BASE + 0x100)
    _put(heap, io + OFFS["debugger_support"]["remote_debugging_enabled"], "<i", 1)
    for addr, nxt, tid in ((t1, t2, 4242), (t2, t1, 4243)):  # t2 -> t1 forms a loop on purpose
        o = addr - HEAP_BASE
        _put(heap, o + OFFS["thread_state"]["next"], "<Q", nxt)
        _put(heap, o + OFFS["thread_state"]["native_thread_id"], "<Q", tid)
        _put(heap, o + OFFS["thread_state"]["thread_id"], "<Q", 0x7F00_DEAD_0000 + tid)
    so = t1 - HEAP_BASE + OFFS["debugger_support"]["remote_debugger_support"]
    _put(heap, so, "<i", pending)
    heap[so + 4 : so + 4 + len(script) + 1] = script + b"\0"

    reader = BytesReader({DATA_BASE: bytes(data), HEAP_BASE: bytes(heap)})
    mappings = [
        runtime.Mapping(DATA_BASE - 0x100000, DATA_BASE, "/usr/lib/x86_64-linux-gnu/libpython3.14.so.1.0", False),
        runtime.Mapping(DATA_BASE, DATA_BASE + len(data), "/usr/lib/x86_64-linux-gnu/libpython3.14.so.1.0", True),
        runtime.Mapping(HEAP_BASE, HEAP_BASE + len(heap), "[heap]", True),
    ]
    return Mem(reader), mappings, rt


def test_version_hex_roundtrip():
    v = PyVersion.from_hex(0x030E00F0)
    assert str(v) == "3.14.0" and v.to_hex() == 0x030E00F0
    assert str(PyVersion.from_hex(0x030D00C1)) == "3.13.0rc1"


def test_image_name_helpers():
    assert is_python_image("/usr/bin/python3.12")
    assert is_python_image("/usr/lib/x86_64-linux-gnu/libpython3.12.so.1.0")
    assert not is_python_image("/usr/lib/python3.12/lib-dynload/_ssl.cpython-312-x86_64-linux-gnu.so")
    assert not is_python_image("[heap]")
    assert str(version_from_image_path("/opt/uv/bin/python3.13t")) == "3.13"


def test_parse_rejects_garbage():
    with pytest.raises(debug_offsets.DebugOffsetsError):
        debug_offsets.parse(b"xdebugpy" + b"\xff" * 600)
    with pytest.raises(debug_offsets.DebugOffsetsError):
        debug_offsets.parse(b"notacook" + b"\0" * 600)


@pytest.mark.parametrize("minor", [13, 14, 15])
def test_parse_build_roundtrip(minor):
    ver = PyVersion(3, minor, 5)
    blob = debug_offsets.build(ver, True, OFFS)
    parsed = debug_offsets.parse(blob)
    assert parsed.version == ver and parsed.free_threaded
    assert parsed.get("thread_state", "native_thread_id") == 0x98
    assert parsed.size == len(blob)


def test_locate_and_walk_314():
    mem, mappings, rt_addr = build_314_image()
    found = runtime.locate_runtimes(mem, mappings)
    assert len(found) == 1
    rt = found[0]
    assert rt.method == "debug_offsets" and rt.address == rt_addr
    assert str(rt.version) == "3.14.0" and rt.free_threaded is False
    assert rt.image.endswith("libpython3.14.so.1.0")
    (interp,) = rt.interpreters
    assert interp.id == 0 and interp.remote_debugging_enabled == 1
    assert [t.native_thread_id for t in interp.threads] == [4242, 4243]  # loop stopped by visited set
    assert interp.threads[0].debugger_script_path == b"/tmp/inj_abc.py"
    assert interp.threads[0].debugger_pending_call == 0


def test_fallback_to_image_name_for_old_versions():
    mem = Mem(BytesReader({0x1000: b"\0" * 0x1000}))
    maps = [runtime.Mapping(0x1000, 0x2000, "/usr/bin/python3.12", True)]
    (rt,) = runtime.locate_runtimes(mem, maps)
    assert rt.method == "image_name" and str(rt.version) == "3.12" and rt.address is None
