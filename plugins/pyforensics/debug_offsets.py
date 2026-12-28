"""Parser for CPython's ``_Py_DebugOffsets`` (3.13+).

``_PyRuntime`` begins with a ``_Py_DebugOffsets`` struct: an 8-byte cookie
``"xdebugpy"``, ``version`` (PY_VERSION_HEX), ``free_threaded`` and a series of
sub-structs whose members are all ``uint64_t`` offsets. Field order per minor
version is taken from CPython's headers (``Include/internal/pycore_runtime.h``
in 3.13, ``Include/internal/pycore_debug_offsets.h`` in 3.14 and 3.15) and is stable
across patch releases (verified 3.13.0 vs 3.13.18, 3.14.0 vs 3.14.10).

No offset is hard-coded elsewhere: every structure offset used by the plugins
comes from here (3.13+) or from the bundled tables (3.8-3.12).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .version import PyVersion

COOKIE = b"xdebugpy"
HEADER_SIZE = 24  # cookie[8] + version + free_threaded

Spec = List[Tuple[str, List[str]]]

_SPEC_313: Spec = [
    ("runtime_state", ["size", "finalizing", "interpreters_head"]),
    ("interpreter_state", [
        "size", "id", "next", "threads_head", "gc", "imports_modules", "sysdict",
        "builtins", "ceval_gil", "gil_runtime_state", "gil_runtime_state_enabled",
        "gil_runtime_state_locked", "gil_runtime_state_holder",
    ]),
    ("thread_state", [
        "size", "prev", "next", "interp", "current_frame", "thread_id",
        "native_thread_id", "datastack_chunk", "status",
    ]),
    ("interpreter_frame", ["size", "previous", "executable", "instr_ptr", "localsplus", "owner"]),
    ("code_object", [
        "size", "filename", "name", "qualname", "linetable", "firstlineno",
        "argcount", "localsplusnames", "localspluskinds", "co_code_adaptive",
    ]),
    ("pyobject", ["size", "ob_type"]),
    ("type_object", ["size", "tp_name", "tp_repr", "tp_flags"]),
    ("tuple_object", ["size", "ob_item", "ob_size"]),
    ("list_object", ["size", "ob_item", "ob_size"]),
    ("dict_object", ["size", "ma_keys", "ma_values"]),
    ("float_object", ["size", "ob_fval"]),
    ("long_object", ["size", "lv_tag", "ob_digit"]),
    ("bytes_object", ["size", "ob_size", "ob_sval"]),
    ("unicode_object", ["size", "state", "length", "asciiobject_size"]),
    ("gc", ["size", "collecting"]),
]

_SPEC_314: Spec = [
    ("runtime_state", ["size", "finalizing", "interpreters_head"]),
    ("interpreter_state", [
        "size", "id", "next", "threads_head", "threads_main", "gc", "imports_modules",
        "sysdict", "builtins", "ceval_gil", "gil_runtime_state",
        "gil_runtime_state_enabled", "gil_runtime_state_locked",
        "gil_runtime_state_holder", "code_object_generation", "tlbc_generation",
    ]),
    ("thread_state", [
        "size", "prev", "next", "interp", "current_frame", "thread_id",
        "native_thread_id", "datastack_chunk", "status",
    ]),
    ("interpreter_frame", [
        "size", "previous", "executable", "instr_ptr", "localsplus", "owner",
        "stackpointer", "tlbc_index",
    ]),
    ("code_object", [
        "size", "filename", "name", "qualname", "linetable", "firstlineno",
        "argcount", "localsplusnames", "localspluskinds", "co_code_adaptive", "co_tlbc",
    ]),
    ("pyobject", ["size", "ob_type"]),
    ("type_object", ["size", "tp_name", "tp_repr", "tp_flags"]),
    ("tuple_object", ["size", "ob_item", "ob_size"]),
    ("list_object", ["size", "ob_item", "ob_size"]),
    ("set_object", ["size", "used", "table", "mask"]),
    ("dict_object", ["size", "ma_keys", "ma_values"]),
    ("float_object", ["size", "ob_fval"]),
    ("long_object", ["size", "lv_tag", "ob_digit"]),
    ("bytes_object", ["size", "ob_size", "ob_sval"]),
    ("unicode_object", ["size", "state", "length", "asciiobject_size"]),
    ("gc", ["size", "collecting"]),
    ("gen_object", ["size", "gi_name", "gi_iframe", "gi_frame_state"]),
    ("llist_node", ["next", "prev"]),
    ("debugger_support", [
        "eval_breaker", "remote_debugger_support", "remote_debugging_enabled",
        "debugger_pending_call", "debugger_script_path", "debugger_script_path_size",
    ]),
]

_SPEC_315: Spec = [
    ("runtime_state", ["size", "finalizing", "interpreters_head"]),
    ("interpreter_state", [
        "size", "id", "next", "threads_head", "threads_main", "gc", "imports_modules",
        "sysdict", "builtins", "ceval_gil", "gil_runtime_state",
        "gil_runtime_state_enabled", "gil_runtime_state_locked",
        "gil_runtime_state_holder", "code_object_generation", "tlbc_generation",
    ]),
    ("thread_state", [
        "size", "prev", "next", "interp", "current_frame", "base_frame", "last_profiled_frame",
        "last_profiled_frame_seq", "thread_id", "native_thread_id", "datastack_chunk", "status",
        "holds_gil", "gil_requested", "current_exception", "exc_state",
    ]),
    ("err_stackitem", ["exc_value"]),
    ("interpreter_frame", [
        "size", "previous", "executable", "instr_ptr", "localsplus", "owner",
        "stackpointer", "tlbc_index",
    ]),
    ("code_object", [
        "size", "filename", "name", "qualname", "linetable", "firstlineno",
        "argcount", "localsplusnames", "localspluskinds", "co_code_adaptive", "co_tlbc",
    ]),
    ("pyobject", ["size", "ob_type"]),
    ("type_object", ["size", "tp_name", "tp_repr", "tp_flags", "tp_basicsize", "tp_dictoffset"]),
    ("heap_type_object", ["size", "ht_cached_keys"]),
    ("tuple_object", ["size", "ob_item", "ob_size"]),
    ("list_object", ["size", "ob_item", "ob_size"]),
    ("set_object", ["size", "used", "table", "mask"]),
    ("dict_object", ["size", "ma_keys", "ma_values"]),
    ("float_object", ["size", "ob_fval"]),
    ("long_object", ["size", "lv_tag", "ob_digit"]),
    ("bytes_object", ["size", "ob_size", "ob_sval"]),
    ("unicode_object", ["size", "state", "length", "asciiobject_size", "compactunicodeobject_size"]),
    ("gc", ["size", "collecting", "frame", "generation_stats_size", "generation_stats"]),
    ("gen_object", ["size", "gi_name", "gi_iframe", "gi_frame_state"]),
    ("llist_node", ["next", "prev"]),
    ("debugger_support", [
        "eval_breaker", "remote_debugger_support", "remote_debugging_enabled",
        "debugger_pending_call", "debugger_script_path", "debugger_script_path_size",
    ]),
]

SPECS: Dict[Tuple[int, int], Spec] = {(3, 13): _SPEC_313, (3, 14): _SPEC_314, (3, 15): _SPEC_315}

# Offsets/sizes larger than this are treated as garbage (a false cookie hit).
_MAX_FIELD = 1 << 20


def spec_size(spec: Spec) -> int:
    return HEADER_SIZE + 8 * sum(len(fields) for _, fields in spec)


MAX_SPEC_SIZE = max(spec_size(s) for s in SPECS.values())


@dataclass
class DebugOffsets:
    version: PyVersion
    free_threaded: bool
    fields: Dict[str, Dict[str, int]] = field(default_factory=dict)
    size: int = 0

    def get(self, struct_name: str, field_name: str) -> Optional[int]:
        return self.fields.get(struct_name, {}).get(field_name)

    def __getitem__(self, key: str) -> Dict[str, int]:
        return self.fields[key]


class DebugOffsetsError(ValueError):
    pass


def parse(buf: bytes) -> DebugOffsets:
    """Parse a ``_Py_DebugOffsets`` image. Raises ``DebugOffsetsError`` if implausible."""
    if len(buf) < HEADER_SIZE or buf[:8] != COOKIE:
        raise DebugOffsetsError("cookie mismatch")
    version_hex, free_threaded = struct.unpack_from("<QQ", buf, 8)
    if version_hex >> 32:
        raise DebugOffsetsError(f"version field not a PY_VERSION_HEX: {version_hex:#x}")
    version = PyVersion.from_hex(version_hex)
    if not version.is_plausible() or version.minor_tuple < (3, 13):
        raise DebugOffsetsError(f"implausible version {version_hex:#x}")
    if free_threaded not in (0, 1):
        raise DebugOffsetsError(f"free_threaded={free_threaded}")
    spec = SPECS.get(version.minor_tuple)
    if spec is None:
        raise DebugOffsetsError(f"no _Py_DebugOffsets layout for {version} (newer than supported?)")
    size = spec_size(spec)
    if len(buf) < size:
        raise DebugOffsetsError("buffer too short")

    fields: Dict[str, Dict[str, int]] = {}
    pos = HEADER_SIZE
    for struct_name, names in spec:
        values = struct.unpack_from(f"<{len(names)}Q", buf, pos)
        pos += 8 * len(names)
        for name, value in zip(names, values):
            if value >= _MAX_FIELD:
                raise DebugOffsetsError(f"{struct_name}.{name}={value:#x} out of range")
        fields[struct_name] = dict(zip(names, values))

    # Structural sanity: sizes non-zero, member offsets inside their struct.
    for struct_name, members in fields.items():
        sz = members.get("size")
        if sz is None:
            continue
        if sz == 0:
            raise DebugOffsetsError(f"{struct_name}.size == 0")
    ts = fields["thread_state"]
    for name in ("next", "interp", "native_thread_id"):
        if ts[name] >= ts["size"]:
            raise DebugOffsetsError(f"thread_state.{name} outside struct")
    return DebugOffsets(version=version, free_threaded=bool(free_threaded), fields=fields, size=size)


def build(version: PyVersion, free_threaded: bool, values: Dict[str, Dict[str, int]]) -> bytes:
    """Serialize a ``_Py_DebugOffsets`` image (used to build synthetic test memory)."""
    spec = SPECS[version.minor_tuple]
    out = bytearray(COOKIE + struct.pack("<QQ", version.to_hex(), int(free_threaded)))
    for struct_name, names in spec:
        for name in names:
            out += struct.pack("<Q", values.get(struct_name, {}).get(name, 0))
    return bytes(out)
