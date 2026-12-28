"""Addresses of the interpreter's static objects without their symbols (PE images).

A DLL that one process maps often has only a few pages of its export directory in memory, so
``PyCode_Type`` or ``_Py_NoneStruct`` cannot be looked up by name. The objects themselves are
in use and resident. The ``ob_type`` of the ``builtins`` dictionary is ``PyDict_Type``, and the
``ob_type`` of that is ``PyType_Type``, the only object that is its own type. Every static type
in the image's writable sections then has ``PyType_Type`` as ``ob_type``, its own address as the
first item of ``tp_mro``, and its name in ``tp_name``. The singletons are values of ``builtins``.

Only what lies inside the interpreter image counts, and a name that two static types carry is
left out. ``tp_name`` can be forged, so an exported symbol, where readable, is always preferred
(``RuntimeInfo.resolve_symbol``).
"""

from __future__ import annotations

from typing import Dict, List, Optional

from .memory import Mem, is_canonical_user_ptr
from .pesym import PeImage

MAX_SECTION = 16 << 20
SINGLETONS = {  # builtins key -> (symbol, name of its type)
    "None": ("_Py_NoneStruct", "NoneType"), "True": ("_Py_TrueStruct", "bool"), "False": ("_Py_FalseStruct", "bool"),
    "Ellipsis": ("_Py_EllipsisObject", "ellipsis"),
    "NotImplemented": ("_Py_NotImplementedStruct", "NotImplementedType"),
}


def static_objects(mem: Mem, rt) -> Dict[str, int]:
    """{symbol name: address} for the built-in types and singletons of ``rt``'s image."""
    from .heapwalk import DictReader
    from .objects import BUILTIN_TYPES, Decoder

    o = rt.offsets
    if o is None or rt.image_base is None or None in (o.get("pyobject", "ob_type"), o.get("type_object", "tp_name")):
        return {}
    sections = PeImage(mem, rt.image_base).sections()
    if not sections:
        return {}
    end = max(start + size for _, start, size, _ in sections)
    ob_type, tp_name = o.get("pyobject", "ob_type"), o.get("type_object", "tp_name")
    tp_mro, item = o.get("type_object", "tp_mro"), o.get("tuple_object", "ob_item")

    def in_image(addr: Optional[int]) -> bool:
        return is_canonical_user_ptr(addr) and rt.image_base <= addr < end

    def type_of(addr: Optional[int]) -> Optional[int]:
        t = mem.ptr(addr + ob_type) if is_canonical_user_ptr(addr) else None
        return t if in_image(t) else None

    metatype = None
    for interp in rt.interpreters:
        t = type_of(type_of(interp.builtins) or type_of(interp.modules))
        if t is not None and type_of(t) == t:
            metatype = t
            break
    if metatype is None:
        return {}

    by_name: Dict[str, List[int]] = {}
    wanted = metatype.to_bytes(8, "little")
    for _, start, size, writable in sections:
        for page in range(start, start + min(size, MAX_SECTION), 0x1000) if writable else ():
            data = mem.read(page, min(0x1000, (start + size - page + 7) & ~7)) or b""
            at = data.find(wanted)
            while at != -1:
                t = page + at - ob_type
                at = data.find(wanted, at + 1)
                if t % 8:
                    continue
                if tp_mro is not None and item is not None:
                    mro = mem.ptr(t + tp_mro)
                    if not is_canonical_user_ptr(mro) or mem.ptr(mro + item) != t:
                        continue
                name = mem.cstring(mem.ptr(t + tp_name) or 0, 128, strict=True)
                if name and name.isascii():
                    by_name.setdefault(name.decode(), []).append(t)
    types = {name: found[0] for name, found in by_name.items() if len(found) == 1}
    out = {symbol: types[name] for symbol, name in BUILTIN_TYPES.items() if name in types}

    reader, decoder = DictReader(mem, rt), Decoder(mem, rt, None)
    for interp in rt.interpreters[:1]:
        for key, value in reader.items(interp.builtins or 0, 4096):
            head = mem.read(key, 64) if in_image(value) and type_of(key) == types.get("str") else None
            symbol, type_name = SINGLETONS.get(decoder.decode_str(key, head) if head else "", (None, None))
            if symbol and type_name in types and type_of(value) == types[type_name]:
                out[symbol] = value
    return out
