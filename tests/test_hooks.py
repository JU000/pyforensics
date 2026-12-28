"""python.hooks: C-pointer triage, audit hook chain / emptied list, eval_frame (synthetic memory, 3.12 layout)."""

import struct

from pyforensics import hooks, offset_tables, runtime
from pyforensics.memory import BytesReader, Mem
from pyforensics.version import PyVersion

RT_ADDR, INTERP, LIST_T = 0x100000, 0x200000, 0x9000


def _hooks(region, mappings=(), image="/usr/bin/python3.12"):
    ver = PyVersion(3, 12, 3)
    offs, _ = offset_tables.lookup(ver)
    rt = runtime.RuntimeInfo(address=RT_ADDR, version=ver, free_threaded=False, method="t", offsets=offs, image=image)
    interp = runtime.InterpreterInfo(address=INTERP, id=0)
    h = hooks.Hooks(Mem(BytesReader(region)), rt, interp, mappings)
    h.t_list = LIST_T
    return h, offs


def test_cpointer_triage():
    maps = [runtime.Mapping(0x400000, 0x500000, "/usr/bin/python3.12", False),
            runtime.Mapping(0x600000, 0x601000, "/tmp/libx.so", False),
            runtime.Mapping(0x700000, 0x701000, "Anonymous Mapping", True),
            runtime.Mapping(0x800000, 0x801000, "/usr/lib/python3.12/lib-dynload/_ssl.so", False)]
    h, _ = _hooks({}, maps)
    assert h.cpointer(0x400010).lib and h.cpointer(0x800010).lib
    lib = h.cpointer(0x600180)
    assert (lib.name, lib.origin, lib.lib) == ("libx.so+0x180", "/tmp/libx.so", False)
    anon = h.cpointer(0x700010)
    assert (anon.origin, anon.lib) == ("anonymous memory", False)
    assert h.cpointer(0x900000).origin == "unmapped"


def test_audit_chain_emptied_list_and_eval_frame():
    _, o = _hooks({})
    hk = o.fields["hooks"]
    interp = bytearray(hk["interp_audit_hooks"] + 64)
    lst = 0x300000
    struct.pack_into("<Q", interp, hk["interp_audit_hooks"], lst)
    struct.pack_into("<Q", interp, hk["interp_eval_frame"], 0x600190)
    rt = bytearray(hk["runtime_audit_hook_head"] + 8)
    e1, e2 = 0x310000, 0x320000
    struct.pack_into("<Q", rt, hk["runtime_audit_hook_head"], e1)
    region = {INTERP: bytes(interp), RT_ADDR: bytes(rt),
              lst: struct.pack("<QQQQ", 1, LIST_T, 0, 0),  # empty list
              e1: struct.pack("<QQQ", e2, 0x700010, 0), e2: struct.pack("<QQQ", e1, 0x600180, 7)}  # cycle-safe
    maps = [runtime.Mapping(0x600000, 0x601000, "/tmp/libx.so", False),
            runtime.Mapping(0x700000, 0x701000, "Anonymous Mapping", True)]
    h, _ = _hooks(region, maps)
    audit = list(h._audit())
    assert [(f.target, f.severity) for f in audit] == [
        ("interp->audit_hooks", "suspicious"), ("runtime chain #0", "suspicious"), ("runtime chain #1", "suspicious")]
    assert audit[0].hook == "(empty list)" and audit[1].origin == "anonymous memory" and audit[2].origin == "/tmp/libx.so"
    ev = list(h._eval_frame())
    assert len(ev) == 1 and ev[0].address == 0x600190 and ev[0].origin == "/tmp/libx.so"


def test_lib_paths():
    h, _ = _hooks({})
    assert h._lib_path("/usr/lib/python3.12/encodings/__init__.py")
    assert h._lib_path("/usr/lib/python3/dist-packages/_distutils_hack/__init__.py")
    assert h._lib_path("<frozen importlib._bootstrap_external>")
    assert not h._lib_path("<hook-payload>") and not h._lib_path("/tmp/x.py") and not h._lib_path(None)


def test_cpointer_extra_mapping_of_image():
    """libffi static trampolines in a static interpreter: a page of the executable mapped again elsewhere."""
    exe = "/home/u/.local/share/uv/python/cpython-3.15.2-linux-x86_64-gnu/bin/python3.15"
    maps = [runtime.Mapping(0x400000, 0x401000, exe, False),       # loaded image: adjacent segments
            runtime.Mapping(0x401000, 0x900000, exe, False),
            runtime.Mapping(0x900000, 0x980000, exe, True),
            runtime.Mapping(0x7F00_0000_0000, 0x7F00_0000_1000, exe, False)]  # trampoline page
    h, _ = _hooks({}, maps, image=exe)
    assert h.cpointer(0x500000).lib
    tramp = h.cpointer(0x7F00_0000_0FE0)
    assert not tramp.lib and tramp.name == "python3.15+0xfe0 (extra mapping)" and "libffi" in tramp.origin


def test_signal_table_is_found_by_its_shape():
    """No offset: NSIG - 1 pairs {tripped, func} after an empty one, nearly all SIG_DFL / None."""
    img, zero, none, fn = 0x600000, 0xA0000000, 0xB0000000, 0xC0000000
    table = [zero] * 64
    table[1], table[11], table[31] = fn, fn, none  # SIGINT, SIGUSR2, SIGSYS
    data = bytes(301 * 8) + bytes(16)  # .data, then signal 0
    decoy = b"".join(struct.pack("<QQ", 0, fn) for _ in range(70)) + bytes(16)  # pairs of another kind
    raw = decoy + data + b"".join(struct.pack("<QQ", 0, p) for p in table)
    raw += bytes(0x2000 - len(raw))
    maps = [runtime.Mapping(img - 0x1000, img, "/usr/bin/python3.12", False),
            runtime.Mapping(img, img + 0x1000, "/usr/bin/python3.12", True),
            runtime.Mapping(img + 0x1000, img + 0x2000, "Anonymous Mapping", True)]
    h, _ = _hooks({img: raw}, maps)
    names = {zero: "int", none: "NoneType", fn: "function"}
    h.s._type_of = lambda p: p
    h.s.types.name = names.get
    h.v.render = lambda p, depth: "0"
    start = raw.index(struct.pack("<QQQQ", 0, zero, 0, fn))
    assert start < 0x1000 < start + 64 * 16  # crosses from the file's last .data page into .bss
    assert h.signal_table() == list(enumerate(table, 1))
    names[zero] = "dict"
    assert h.signal_table() == []


def test_signal_table_next_to_a_missing_page():
    """Past the first block, with the pages around the table's not in the dump (usual on Windows)."""
    img, zero, none = 0x600000, 0xA0000000, 0xB0000000
    page = img + (1 << 20) + 0x5000
    table = [none, zero] * 11
    raw = bytes(0x1C0) + b"".join(struct.pack("<QQ", 0, p) for p in table)
    maps = [runtime.Mapping(img, img + (3 << 20), "\\py312\\python312.dll", True)]
    h, _ = _hooks({page: raw + bytes(0x1000 - len(raw))}, maps, image="\\py312\\python312.dll")
    h.rt.platform = "windows"
    h.s._type_of = lambda p: p
    h.s.types.name = {zero: "int", none: "NoneType"}.get
    h.v.render = lambda p, depth: "0"
    assert h.signal_table() == list(enumerate(table, 1))
