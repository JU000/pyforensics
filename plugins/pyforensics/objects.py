"""Type resolution and best-effort decoding of CPython objects from raw memory.

All layouts come from ``RuntimeInfo.offsets`` (in-memory ``_Py_DebugOffsets`` +
supplementary tables). Type objects are identified by address: built-in types
through the image's exported symbols (``PyUnicode_Type`` ...), other types by
validating that the candidate's own ``ob_type`` is ``PyType_Type`` or a metaclass
(a type whose ``tp_base`` chain reaches ``PyType_Type``) and reading ``tp_name``.
Requiring the metaclass to *subclass* ``type`` keeps instances of static types
(a ``member_descriptor``: its ``ob_type``'s ``ob_type`` is ``type`` too) out.
A candidate must also satisfy the invariant of every ready type: ``tp_mro`` is a
tuple whose first item is the type itself. Stray pointers in freed blocks that
happen to pass the metatype test fail it.
"""

from __future__ import annotations

import struct
from typing import Dict, Optional, Tuple

from .memory import Mem, is_canonical_user_ptr
from .runtime import RuntimeInfo

BUILTIN_TYPES = {
    "PyUnicode_Type": "str", "PyBytes_Type": "bytes", "PyByteArray_Type": "bytearray",
    "PyDict_Type": "dict", "PyList_Type": "list", "PyTuple_Type": "tuple", "PySet_Type": "set",
    "PyFrozenSet_Type": "frozenset", "PyFloat_Type": "float", "PyLong_Type": "int",
    "PyBool_Type": "bool", "PyComplex_Type": "complex", "PyCode_Type": "code",
    "PyFunction_Type": "function", "PyModule_Type": "module", "PyType_Type": "type",
    "PyMethod_Type": "method", "PyCell_Type": "cell", "PyFrame_Type": "frame",
    "PyGen_Type": "generator", "PyCoro_Type": "coroutine", "PyMemoryView_Type": "memoryview",
    "PySlice_Type": "slice", "PyProperty_Type": "property", "PyCFunction_Type": "builtin_function_or_method",
    # resolved by symbol too, so they are named even when tp_name's page is not resident
    "_PyNamespace_Type": "types.SimpleNamespace", "PyBaseObject_Type": "object", "_PyNone_Type": "NoneType",
    "PyClassMethod_Type": "classmethod", "PyStaticMethod_Type": "staticmethod", "PyCapsule_Type": "PyCapsule",
    "PyRange_Type": "range", "PyEnum_Type": "enumerate", "PyMethodDescr_Type": "method_descriptor",
    "PyDictProxy_Type": "mappingproxy", "PyCell_Type": "cell", "PyByteArray_Type": "bytearray",
    "PyMemberDescr_Type": "member_descriptor", "PyGetSetDescr_Type": "getset_descriptor",
    "PyWrapperDescr_Type": "wrapper_descriptor", "PyClassMethodDescr_Type": "classmethod_descriptor",
    "PyAsyncGen_Type": "async_generator",
    "PyFrozenDict_Type": "frozendict",  # 3.15+: PyDictObject layout plus a cached hash
    "PyLazyImport_Type": "lazy_import",  # 3.15+ (PEP 810) placeholder in a module namespace
}

MAX_STR = 4096


class TypeResolver:
    def __init__(self, mem: Mem, rt: RuntimeInfo):
        self.mem = mem
        self.rt = rt
        self.by_addr: Dict[int, str] = {}
        self._sym: Dict[str, Optional[int]] = {}
        for sym, name in BUILTIN_TYPES.items():
            addr = self.sym(sym)
            if addr:
                self.by_addr[addr] = name
        self.type_type = next((a for a, n in self.by_addr.items() if n == "type"), None)
        self._cache: Dict[int, Optional[str]] = {}
        o = rt.offsets
        if o is None or o.get("pyobject", "ob_type") is None or o.get("type_object", "tp_name") is None:
            raise ValueError("no object layout for this runtime")
        self.ob_type = o.get("pyobject", "ob_type")
        self.tp_name = o.get("type_object", "tp_name")
        self.tp_base = o.get("type_object", "tp_base")
        self.tp_mro = o.get("type_object", "tp_mro")
        self.t_tuple = next((a for a, n in self.by_addr.items() if n == "tuple"), None)
        self.tup_size, self.tup_item = o.get("tuple_object", "ob_size"), o.get("tuple_object", "ob_item")
        self._meta: Dict[int, bool] = {}
        self.anchored: Dict[str, int] = {}
        if "function" not in self.by_addr.values():
            self._anchor_function()

    def _anchor_function(self) -> None:
        """Find ``PyFunction_Type`` without its symbol (symbol-table or ``tp_name`` pages can
        be non-resident). Functions defined by a module have ``func_globals`` == that
        module's ``md_dict`` and ``func_code`` pointing at a code object, so the
        ``ob_type`` shared by such values of ``sys.modules`` modules is the function type
        (majority vote, the candidate must pass the type-object checks)."""
        from collections import Counter

        from .heapwalk import DictReader

        o = self.rt.offsets
        t_module = next((a for a, n in self.by_addr.items() if n == "module"), None)
        t_code = next((a for a, n in self.by_addr.items() if n == "code"), None)
        md_dict, f_code, f_glob = (o.get("module_object", "md_dict"), o.get("function_object", "func_code"),
                                   o.get("function_object", "func_globals"))
        if None in (t_module, t_code, md_dict, f_code, f_glob, self.type_type):
            return
        dr = DictReader(self.mem, self.rt)
        if not dr.ok:
            return
        votes: Counter = Counter()
        for interp in self.rt.interpreters:
            if not is_canonical_user_ptr(interp.modules):
                continue
            for n_mod, (_k, mod) in enumerate(dr.items(interp.modules, 4096)):
                if n_mod > 400 or sum(votes.values()) >= 64:
                    break
                if self.mem.ptr(mod + self.ob_type) != t_module:
                    continue
                d = self.mem.ptr(mod + md_dict)
                if not is_canonical_user_ptr(d):
                    continue
                for _k2, v in dr.items(d, 4096):
                    if not is_canonical_user_ptr(v) or self.mem.ptr(v + f_glob) != d:
                        continue
                    code = self.mem.ptr(v + f_code)
                    if is_canonical_user_ptr(code) and self.mem.ptr(code + self.ob_type) == t_code:
                        t = self.mem.ptr(v + self.ob_type)
                        if t not in self.by_addr:
                            votes[t] += 1
        for t, n in votes.most_common(1):
            meta = self.mem.ptr(t + self.ob_type)
            if n >= 3 and meta == self.type_type and self._mro_self(t):
                self.by_addr[t] = "function"
                self.anchored["function"] = t
                self._sym["PyFunction_Type"] = t

    def sym(self, name: str) -> Optional[int]:
        """Exported symbol of the interpreter image; for core types found by
        ``_anchor_*`` when the symbol table was not readable, the anchored address."""
        if name not in self._sym:
            self._sym[name] = self.rt.resolve_symbol(self.mem, name)
        return self._sym[name]

    def _mro_self(self, t: int) -> bool:
        """``t.__mro__[0] is t`` (checked only when the layout is known)."""
        if None in (self.tp_mro, self.t_tuple, self.tup_size, self.tup_item):
            return True
        mro = self.mem.ptr(t + self.tp_mro)
        if not is_canonical_user_ptr(mro) or self.mem.ptr(mro + self.ob_type) != self.t_tuple:
            return False
        n = self.mem.i64(mro + self.tup_size)
        return n is not None and 1 <= n <= 4096 and self.mem.ptr(mro + self.tup_item) == t

    def _is_metatype(self, meta: int) -> bool:
        """``meta`` is ``type`` or a subclass of it (bounded ``tp_base`` walk)."""
        if meta == self.type_type:
            return True
        if meta in self._meta:
            return self._meta[meta]
        ok, cur, n = False, meta, 0
        if self.tp_base is not None:
            while is_canonical_user_ptr(cur) and n < 32:
                cur, n = self.mem.ptr(cur + self.tp_base), n + 1
                if cur == self.type_type:
                    ok = True
                    break
        self._meta[meta] = ok
        return ok

    def name(self, type_addr: Optional[int]) -> Optional[str]:
        """Type name for a candidate ``ob_type`` value, or None if it is not a type object."""
        if not is_canonical_user_ptr(type_addr):
            return None
        if type_addr in self.by_addr:
            return self.by_addr[type_addr]
        if type_addr in self._cache:
            return self._cache[type_addr]
        result = None
        meta = self.mem.ptr(type_addr + self.ob_type)
        if self.type_type is not None and is_canonical_user_ptr(meta):
            if self._is_metatype(meta) and self._mro_self(type_addr):
                p = self.mem.ptr(type_addr + self.tp_name)
                raw = self.mem.cstring(p, 128) if is_canonical_user_ptr(p) else None
                if raw and all(0x20 <= c < 0x7F for c in raw):
                    result = raw.decode()
        self._cache[type_addr] = result
        return result

    def is_type_object(self, addr: Optional[int]) -> bool:
        """``addr`` is a type object, whether or not its ``tp_name`` string is readable."""
        if not is_canonical_user_ptr(addr):
            return False
        if addr in self.by_addr:
            return True
        meta = self.mem.ptr(addr + self.ob_type)
        return (self.type_type is not None and is_canonical_user_ptr(meta) and self._is_metatype(meta)
                and self._mro_self(addr))

    def is_builtin(self, type_addr: int) -> bool:
        return type_addr in self.by_addr


class Decoder:
    """Decode an object image (bytes starting at the object header) by type name."""

    def __init__(self, mem: Mem, rt: RuntimeInfo, types: TypeResolver):
        self.mem = mem
        self.o = rt.offsets
        self.types = types

    def _f(self, s: str, f: str) -> Optional[int]:
        return self.o.get(s, f) if self.o else None

    # -- helpers reading through pointers (target may be live or freed) --
    def str_at(self, addr: Optional[int], limit: int = 256) -> Optional[str]:
        if not is_canonical_user_ptr(addr):
            return None
        head = self.mem.read(addr, 64)
        if head is None:
            return None
        if self.types.name(struct.unpack_from("<Q", head, self.types.ob_type)[0]) != "str":
            return None
        return self.decode_str(addr, head, limit)

    def str_state(self, word: int) -> Optional[Tuple[int, int, int]]:
        """(kind, compact, ascii) from a str ``state`` word; bit positions come from the
        offset table (probed from the bitfield by tools/gen_offsets)."""
        ks, kb = self._f("unicode_object", "state_kind_shift"), self._f("unicode_object", "state_kind_bits")
        cb, ab = self._f("unicode_object", "state_compact_bit"), self._f("unicode_object", "state_ascii_bit")
        if None in (ks, kb, cb, ab):
            return None
        return (word >> ks) & ((1 << kb) - 1), (word >> cb) & 1, (word >> ab) & 1

    def decode_str(self, addr: int, head: bytes, limit: int = MAX_STR) -> Optional[str]:
        st, ln = self._f("unicode_object", "state"), self._f("unicode_object", "length")
        ascii_sz = self._f("unicode_object", "asciiobject_size")
        compact_sz = self._f("unicode_object", "compactobject_size")
        if None in (st, ln, ascii_sz, compact_sz):
            return None
        length = struct.unpack_from("<q", head, ln)[0]
        bits = self.str_state(struct.unpack_from("<I", head, st)[0])
        if bits is None:
            return None
        kind, compact, is_ascii = bits
        if not 0 <= length <= 1 << 24 or kind not in (1, 2, 4) or not compact:
            return None
        n = min(length, limit)
        data_off = ascii_sz if is_ascii else compact_sz
        raw = self.mem.read(addr + data_off, n * kind) if n else b""  # a reader returns None for size 0
        if raw is None:
            return None
        codec = {1: "latin-1", 2: "utf-16-le", 4: "utf-32-le"}[kind]
        try:
            # surrogatepass: lone surrogates are legal in str (e.g. surrogateescape'd file names)
            text = raw.decode(codec, "surrogatepass")
        except UnicodeDecodeError:
            return None
        return text + ("…" if length > n else "")

    def preview(self, addr: int, tname: str, blk: bytes) -> str:
        try:
            return self._preview(addr, tname, blk) or ""
        except (struct.error, ValueError, IndexError):
            return ""

    def _preview(self, addr: int, tname: str, blk: bytes) -> Optional[str]:
        if tname == "str":
            s = self.decode_str(addr, blk[:64], 512)
            return None if s is None else repr(s)
        if tname == "bytes":
            n_off, s_off = self._f("bytes_object", "ob_size"), self._f("bytes_object", "ob_sval")
            n = struct.unpack_from("<q", blk, n_off)[0]
            if not 0 <= n <= len(blk) - s_off:
                return f"<bytes len={n} (spans beyond block)>"
            return repr(blk[s_off : s_off + n])
        if tname == "float":
            fval = self._f("float_object", "ob_fval")
            return None if fval is None else repr(struct.unpack_from("<d", blk, fval)[0])
        if tname == "int":
            return self._long(blk)
        if tname in ("tuple", "list"):
            s = f"{tname}_object"
            n = struct.unpack_from("<q", blk, self._f(s, "ob_size"))[0]
            if not 0 <= n <= 1 << 20:
                return None
            if tname == "tuple":
                items_addr = addr + self._f(s, "ob_item")
            else:
                items_addr = struct.unpack_from("<Q", blk, self._f(s, "ob_item"))[0]
            first = self.mem.ptr(items_addr) if n else None
            fs = self.str_at(first, 96) if first else None
            if fs is not None:
                return f"len={n} [0]={fs!r}"
            return f"len={n} [0]=<{first:#x}>" if first else f"len={n}"
        if tname == "code":
            name = self.str_at(struct.unpack_from("<Q", blk, self._f("code_object", "name"))[0])
            fn = self.str_at(struct.unpack_from("<Q", blk, self._f("code_object", "filename"))[0])
            return f"name={name!r} filename={fn!r}"
        if tname == "function":
            p = struct.unpack_from("<Q", blk, self._f("function_object", "func_name"))[0]
            name = self.str_at(p)
            out = f"name={name!r}" if name is not None else f"name=<{p:#x}>"
            # func_clear() (3.12+) resets func_name/qualname to "" on dealloc but keeps
            # func_code, whose co_name still carries the original name.
            c_off, n_off = self._f("function_object", "func_code"), self._f("code_object", "name")
            if not name and c_off is not None and n_off is not None:
                code = struct.unpack_from("<Q", blk, c_off)[0]
                cname = self.str_at(self.mem.ptr(code + n_off)) if is_canonical_user_ptr(code) else None
                if cname:
                    out += f" code.name={cname!r}"
            return out
        if tname == "dict":
            used = self._f("dict_object", "ma_used")
            return f"ma_used={struct.unpack_from('<q', blk, used)[0]}" if used is not None else None
        return None

    def _long(self, blk: bytes) -> Optional[str]:
        dsize, dbits = self._f("long_object", "digit_size"), self._f("long_object", "digit_bits")
        dig_off = self._f("long_object", "ob_digit")
        if None in (dsize, dbits, dig_off):
            return None
        if self._f("long_object", "lv_tag") is not None:  # 3.12+
            tag = struct.unpack_from("<Q", blk, self._f("long_object", "lv_tag"))[0]
            ndigits, sign = tag >> 3, 1 - (tag & 3)
        else:
            size = struct.unpack_from("<q", blk, self._f("long_object", "ob_size"))[0]
            ndigits, sign = abs(size), (1 if size > 0 else -1 if size < 0 else 0)
        if ndigits > (len(blk) - dig_off) // dsize or ndigits > 64:
            return None
        value = 0
        for i in range(ndigits):
            d = int.from_bytes(blk[dig_off + i * dsize : dig_off + (i + 1) * dsize], "little")
            value |= d << (dbits * i)
        return str(sign * value)
