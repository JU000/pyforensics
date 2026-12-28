"""Render CPython objects from memory as short, ``repr``-like text (3.8-3.15).

Used by ``python.stack`` (local variables) and ``python.objects`` (module globals,
class attributes, instances). Every layout comes from the offsets provider:

* built-in scalars and containers: str, bytes, int, float, bool/None/Ellipsis
  (singletons by exported symbol), tuple, list, dict (``DictReader``), set/frozenset;
* functions (with their default argument values and closure variables), code, modules,
  types, cells (dereferenced), bound methods;
* ``decimal.Decimal`` (the C type), checked against its own digit count;
* ``collections.deque`` items, and the text of ``io.StringIO`` / ``io.BytesIO`` buffers
  (both StringIO states: still accumulating, or a UCS-4 buffer);
* instances of other types: ``ClassName(attr=value, ...)`` from the instance's
  attributes - ``__slots__`` members (``PyMemberDef`` offsets of the member
  descriptors in the class namespaces), the ``tp_dictoffset`` dict (<=3.10 and non-managed types), the managed
  dict (3.11+: ``dict_offset`` before the object; 3.11 split values at
  ``values_offset``; 3.12 a tagged dict-or-values word) or inline values (3.13+:
  ``PyDictValues`` at ``tp_basicsize``, names from the type's ``ht_cached_keys``).

Rendering is bounded (depth, items, characters) and cycle-safe.
"""

from __future__ import annotations

import decimal
import struct
from typing import Dict, Iterator, List, Optional, Set, Tuple

from .heapwalk import DictReader
from .memory import Mem, is_canonical_user_ptr
from .objects import Decoder, TypeResolver
from .runtime import RuntimeInfo

MAX_ITEMS = 8
MAX_TEXT = 200  # default characters / bytes shown per str, bytes, bytearray value
MAX_TEXT_CAP = 1 << 24  # --max-text 0 ("no limit") still stops here
MAX_ATTRS = 64
DEQUE, STRINGIO, BYTESIO = "collections.deque", "_io.StringIO", "_io.BytesIO"
DECIMAL = "decimal.Decimal"
MAX_DECIMAL_WORDS = 1 << 12  # 19 digits each


def text_limit(max_text: Optional[int]) -> int:
    """--max-text value -> characters / bytes to read (0 or less: the whole value, up to the cap)."""
    return max_text if max_text and max_text > 0 else MAX_TEXT_CAP


class ValueReader:
    max_text = MAX_TEXT

    def __init__(self, mem: Mem, rt: RuntimeInfo, types: Optional[TypeResolver] = None, max_text: int = MAX_TEXT):
        self.mem, self.rt, self.o = mem, rt, rt.offsets
        self.max_text = text_limit(max_text)
        self.types = types or TypeResolver(mem, rt)
        self.dec = Decoder(mem, rt, self.types)
        self.dicts = DictReader(mem, rt)
        sym = self.types.sym
        self.singletons = {a: v for a, v in (
            (sym("_Py_NoneStruct"), "None"), (sym("_Py_TrueStruct"), "True"),
            (sym("_Py_FalseStruct"), "False"), (sym("_Py_EllipsisObject"), "Ellipsis"),
            (sym("_Py_NotImplementedStruct"), "NotImplemented"),
        ) if a}
        self.set_dummy = sym("_PySet_Dummy")
        self.ob_type = self.types.ob_type
        self.tag = self.f("stackref", "tag_mask") or 0

    def f(self, s: str, n: str) -> Optional[int]:
        return self.o.get(s, n) if self.o else None

    # ---------------------------------------------------------------- basics --
    def type_of(self, obj: int) -> Optional[int]:
        return self.mem.ptr(obj + self.ob_type) if is_canonical_user_ptr(obj) else None

    def type_name(self, obj: int) -> Optional[str]:
        return self.types.name(self.type_of(obj))

    def untag(self, p: Optional[int]) -> Optional[int]:
        """Strip ``_PyStackRef`` tag bits (3.14+ frame slots); identity elsewhere."""
        return None if p is None else p & ~self.tag

    def str_(self, p: Optional[int], limit: int = MAX_TEXT) -> Optional[str]:
        return self.dec.str_at(p, limit) if p else None

    def tuple_items(self, t: int, limit: int = 1 << 16) -> List[int]:
        n = self.mem.i64(t + self.f("tuple_object", "ob_size"))
        if n is None or not 0 <= n <= limit:
            return []
        raw = self.mem.read(t + self.f("tuple_object", "ob_item"), 8 * n) if n else b""
        return list(struct.unpack(f"<{n}Q", raw)) if raw else []

    def list_items(self, lst: int, limit: int = 1 << 16) -> List[int]:
        n = self.mem.i64(lst + self.f("list_object", "ob_size"))
        items = self.mem.ptr(lst + self.f("list_object", "ob_item"))
        if n is None or not 0 <= n <= limit or (n and not is_canonical_user_ptr(items)):
            return []
        raw = self.mem.read(items, 8 * n) if n else b""
        return list(struct.unpack(f"<{n}Q", raw)) if raw else []

    def set_items(self, s: int, limit: int = 1 << 16) -> List[int]:
        mask, table = self.mem.i64(s + self.f("set_object", "mask")), self.mem.ptr(s + self.f("set_object", "table"))
        es, ek = self.f("set_object", "entry_size"), self.f("set_object", "entry_key")
        if mask is None or not 0 <= mask < limit or not is_canonical_user_ptr(table):
            return []
        raw = self.mem.read(table, (mask + 1) * es)
        if raw is None:
            return []
        out = []
        for i in range(mask + 1):
            k = struct.unpack_from("<Q", raw, i * es + ek)[0]
            if k and k != self.set_dummy and is_canonical_user_ptr(k):  # dummy = deleted entry
                out.append(k)
        return out

    def deque_items(self, p: int, limit: int = 1 << 16) -> Optional[List[int]]:
        """Items of a ``collections.deque``, or None unless every link of its layout holds:
        both indices inside a block, and the last item in ``rightblock`` at ``rightindex``."""
        f = lambda n: self.f("deque_object", n)  # noqa: E731
        if f("leftblock") is None:
            return None
        n, blk, i = self.mem.i64(p + f("ob_size")), self.mem.ptr(p + f("leftblock")), self.mem.i64(p + f("leftindex"))
        right, ri, maxlen = (self.mem.ptr(p + f("rightblock")), self.mem.i64(p + f("rightindex")),
                             self.mem.i64(p + f("maxlen")))
        size = f("blocklen")
        if None in (n, i, ri, maxlen) or not (0 <= i <= size and -1 <= ri < size and -1 <= maxlen) \
                or not 0 <= n <= limit or (maxlen >= 0 and n > maxlen) \
                or not (is_canonical_user_ptr(blk) and is_canonical_user_ptr(right)):
            return None
        out: List[int] = []
        while len(out) < n:
            if i == size:
                blk, i = self.mem.ptr(blk + f("block_rightlink")), 0
                if not is_canonical_user_ptr(blk):
                    return None
            take = min(size - i, n - len(out))
            raw = self.mem.read(blk + f("block_data") + 8 * i, 8 * take)
            if raw is None:
                return None
            out += struct.unpack(f"<{take}Q", raw)
            i += take
        return out if not n or (blk == right and i - 1 == ri) else None

    def stringio_text(self, p: int, limit: int) -> Optional[Tuple[str, int]]:
        """(text up to ``limit`` characters, total length) of an ``io.StringIO``. Until the first
        seek / read, the text is in an accumulator (lists of str up to 3.11, a
        ``_PyUnicodeWriter`` from 3.12); afterwards it is a UCS-4 buffer."""
        f = lambda n: self.f("stringio_object", n)  # noqa: E731
        if f("state") is None:
            return None
        if self.mem.i32(p + f("state")) != f("state_accumulating"):
            data, n, kind = self.mem.ptr(p + f("buf")), self.mem.i64(p + f("string_size")), 4
        elif f("accu_large") is not None:
            parts = [self.str_(x, limit) for k in ("accu_large", "accu_small")
                     for lst in (self.mem.ptr(p + f(k)),) if self.type_name(lst or 0) == "list"
                     for x in self.list_items(lst)]
            text = "".join(x or "" for x in parts)
            return text[:limit], len(text)
        else:
            w = p + f("writer") if f("writer") is not None else self.mem.ptr(p + f("writer_ptr"))
            if not is_canonical_user_ptr(w):
                return None
            data, n, kind = (self.mem.ptr(w + f("writer_data")), self.mem.i64(w + f("writer_pos")),
                             self.mem.i32(w + f("writer_kind")))
        if n == 0:
            return "", 0
        if n is None or not 0 < n <= MAX_TEXT_CAP or kind not in (1, 2, 4) or not is_canonical_user_ptr(data):
            return None
        raw = self.mem.read(data, min(n, limit) * kind)
        if raw is None:
            return None
        return raw.decode({1: "latin-1", 2: "utf-16-le", 4: "utf-32-le"}[kind], "replace"), n

    def decimal_text(self, p: int) -> Optional[str]:
        """``str()`` of a C ``decimal.Decimal``, or None unless its fields agree with each other:
        the coefficient (base 10**19 words, lowest first) must have exactly ``digits`` digits."""
        f = lambda n: self.f("decimal_object", n)  # noqa: E731
        if f("digits") is None:
            return None
        flags, exp, digits = self.mem.u8(p + f("flags")), self.mem.i64(p + f("exp")), self.mem.i64(p + f("digits"))
        n, alloc, data = self.mem.i64(p + f("len")), self.mem.i64(p + f("alloc")), self.mem.ptr(p + f("data"))
        if None in (flags, exp, digits, n, alloc) or not 0 <= n <= min(alloc, MAX_DECIMAL_WORDS):
            return None
        sign = "-" if flags & f("flag_neg") else ""
        if flags & f("flag_inf"):
            return sign + "Infinity"
        nan = "sNaN" if flags & f("flag_snan") else "NaN" if flags & f("flag_nan") else ""
        if nan and not n:
            return sign + nan
        raw = self.mem.read(data, 8 * n) if n and is_canonical_user_ptr(data) else None
        if raw is None:
            return None
        words, width = struct.unpack(f"<{n}Q", raw), f("word_digits")
        coef = str(words[-1]) + "".join(f"{w:0{width}d}" for w in reversed(words[:-1]))
        if any(w >= 10 ** width for w in words) or len(coef) != digits or (n > 1 and not words[-1]):
            return None
        try:
            return str(decimal.Decimal(f"{sign}{nan}{coef}" if nan else f"{sign}{coef}E{exp}"))
        except ArithmeticError:  # an exponent no Decimal can have
            return None

    def closure(self, fn: int) -> List[Tuple[str, int]]:
        """(name, value) of the variables a function closes over (its cells, in ``co_freevars`` order)."""
        off, ref = self.f("function_object", "func_closure"), self.f("cell_object", "ob_ref")
        tup = self.mem.ptr(fn + off) if off is not None else None
        if ref is None or not is_canonical_user_ptr(tup) or self.type_name(tup) != "tuple":
            return []
        names: List[Optional[str]] = []
        code, co = self.mem.ptr(fn + self.f("function_object", "func_code")), lambda n: self.f("code_object", n)
        if is_canonical_user_ptr(code):
            if co("freevars") is not None:
                names = [self.str_(x, 128) for x in self.tuple_items(self.mem.ptr(code + co("freevars")) or 0, 1024)]
            elif co("localsplusnames") is not None and co("fast_free") is not None:
                allnames = self.tuple_items(self.mem.ptr(code + co("localsplusnames")) or 0, 4096)
                kinds = self.mem.read((self.mem.ptr(code + co("localspluskinds")) or 0)
                                      + self.f("bytes_object", "ob_sval"), len(allnames)) or b""
                names = [self.str_(x, 128) for x, k in zip(allnames, kinds) if k & co("fast_free")]
        out = []
        for i, cell in enumerate(self.tuple_items(tup, 1024)):
            if self.type_name(cell) == "cell":
                out.append(((names[i] if i < len(names) else None) or f"cell{i}", self.mem.ptr(cell + ref) or 0))
        return out

    def dict_items(self, d: int, limit: int = 1 << 16) -> Iterator[Tuple[int, int]]:
        return self.dicts.items(d, limit)

    def str_dict(self, d: int, limit: int = 1 << 16) -> Dict[str, int]:
        out = {}
        for k, v in self.dict_items(d, limit):
            ks = self.str_(k, 256)
            if ks is not None:
                out[ks] = v
        return out

    # ----------------------------------------------------------- attributes --
    def instance_attrs(self, obj: int) -> List[Tuple[str, int]]:
        """Instance attributes, whatever the version's storage: ``__slots__`` members
        first, then the instance dictionary / values."""
        t = self.type_of(obj)
        if not is_canonical_user_ptr(t):
            return []
        slots = self.slot_attrs(obj, t)
        seen = {k for k, _ in slots}
        return slots + [(k, v) for k, v in self._storage_attrs(obj, t) if k not in seen]

    def slot_attrs(self, obj: int, t: int) -> List[Tuple[str, int]]:
        """``__slots__`` values: object-typed ``PyMemberDef`` entries of the member
        descriptors in the namespaces of the heap types on the type's MRO."""
        md = self.o.fields.get("member_descr") if self.o else None
        mro_off, dict_off = self.f("type_object", "tp_mro"), self.f("type_object", "tp_dict")
        heap = self.f("type_object", "flag_heaptype")
        if not md or None in (mro_off, dict_off, heap):
            return []
        t_member = next((a for a, n in self.types.by_addr.items() if n == "member_descriptor"), None)
        mro = self.mem.ptr(t + mro_off)
        bases = self.tuple_items(mro, 64) if is_canonical_user_ptr(mro) else [t]
        out: List[Tuple[str, int]] = []
        for base in bases:
            if not ((self.mem.u64(base + self.f("type_object", "tp_flags")) or 0) & heap):
                continue  # built-in bases: their members are C fields, not object slots
            d = self.mem.ptr(base + dict_off)
            if not is_canonical_user_ptr(d):
                continue
            for k, desc in self.dict_items(d, 1 << 12):
                if t_member is None or self.type_of(desc) != t_member:
                    continue
                mdef = self.mem.ptr(desc + md["d_member"])
                if not is_canonical_user_ptr(mdef):
                    continue
                mtype = self.mem.i32(mdef + md["def_type"])
                if mtype not in (md["type_object"], md["type_object_ex"]):
                    continue
                off = self.mem.i64(mdef + md["def_offset"])
                name = self.str_(k, 256)
                if name is None or off is None or not 0 < off < 1 << 16:
                    continue
                val = self.mem.ptr(obj + off)
                if val:  # an unset slot holds NULL
                    out.append((name, val))
                if len(out) >= MAX_ATTRS:
                    return out
        return out

    def _storage_attrs(self, obj: int, t: int) -> List[Tuple[str, int]]:
        flags = self.mem.u64(t + self.f("type_object", "tp_flags")) or 0
        out: List[Tuple[str, int]] = []
        md = self.o.fields.get("managed_dict", {}) if self.o else {}
        managed = md.get("flag_managed_dict")
        if managed is not None and flags & managed:
            word = self.mem.ptr(obj + md["dict_offset"])
            if md.get("dict_or_values"):
                # 3.12 (pycore_object.h): _PyDictOrValues_SetValues stores ``values - 1``
                # (odd => values); _PyDictOrValues_GetValues returns ``dorv.values + 1``.
                if word and word & 1:
                    return self._values_attrs(t, (word + 1) + md["values_values"])
                return self._dict_attrs(word)
            if word:
                return self._dict_attrs(word)
            if "values_offset" in md:  # 3.11 split values before the object
                vals = self.mem.ptr(obj + md["values_offset"])
                return self._values_attrs(t, vals + md["values_values"]) if vals else []
            inline = md.get("flag_inline_values")
            if inline is not None and flags & inline:  # 3.13+: values after the object
                base = obj + (self.mem.i64(t + self.f("type_object", "tp_basicsize")) or 0)
                valid = self.mem.u8(base + md["values_valid"])
                if valid:
                    return self._values_attrs(t, base + md["values_values"])
            return out
        off = self.mem.i64(t + self.f("type_object", "tp_dictoffset"))
        if off and off > 0:
            return self._dict_attrs(self.mem.ptr(obj + off))
        return out

    def _dict_attrs(self, d: Optional[int]) -> List[Tuple[str, int]]:
        if not is_canonical_user_ptr(d):
            return []
        return list(self.str_dict(d, MAX_ATTRS).items())

    def _values_attrs(self, t: int, values_array: int) -> List[Tuple[str, int]]:
        keys = self.mem.ptr(t + self.f("type_object", "ht_cached_keys"))
        if not is_canonical_user_ptr(keys):
            return []
        out = []
        for k, v in self.dicts.keys_items(keys, values_array, MAX_ATTRS):
            ks = self.str_(k, 256)
            if ks is not None:
                out.append((ks, v))
        return out

    # ------------------------------------------------------------ rendering --
    def function_defaults(self, p: int, depth: int = 1, seen: Set[int] = frozenset()) -> str:
        """`` defaults=(...)`` / `` kwdefaults={...}`` of function ``p``, "" when it has none.

        Default values are bound when the ``def`` runs and live in the function object,
        not in its code object, so a ``.pyc`` rebuilt from the code does not have them
        (e.g. a URL passed as ``def upload(data, url="http://..."):``).
        """
        out = []
        for field, label in (("func_defaults", "defaults"), ("func_kwdefaults", "kwdefaults")):
            off = self.f("function_object", field)
            d = self.mem.ptr(p + off) if off is not None else None
            if d and self.singletons.get(d) != "None":  # NULL when the function has none
                out.append(f" {label}={self.render(d, max(depth, 1), set(seen) | {p})}")
        return "".join(out)

    def function_closure(self, p: int, depth: int = 1, seen: Set[int] = frozenset()) -> str:
        """`` closure={name=value, ...}``: state a wrapper keeps outside its code and globals."""
        items = self.closure(p)
        if not items:
            return ""
        s = set(seen) | {p}
        body = ", ".join(f"{k}={self.render(v, depth, s)}" for k, v in items[:MAX_ITEMS])
        return f" closure={{{body}{', …' if len(items) > MAX_ITEMS else ''}}}"

    def _deque(self, p: int, depth: int, seen: Set[int], label: str = "deque") -> Optional[str]:
        items = self.deque_items(p)
        if items is None:
            return None
        if depth <= 0:
            return f"<{label} {p:#x} len={len(items)}>"
        body = ", ".join(self.render(x, depth - 1, seen | {p}) for x in items[:MAX_ITEMS])
        more = f", …], len={len(items)}" if len(items) > MAX_ITEMS else "]"
        return f"{label}([{body}{more})"

    def render(self, p: Optional[int], depth: int = 2, _seen: Optional[Set[int]] = None) -> str:
        p = self.untag(p)
        if not p:
            return "<NULL>"
        if p in self.singletons:
            return self.singletons[p]
        if not is_canonical_user_ptr(p):
            return f"<{p:#x}>"
        seen = _seen if _seen is not None else set()
        tn = self.type_name(p)
        if tn is None:  # not a type, or its tp_name string is not resident in the dump
            t = self.type_of(p)
            dq = self._deque(p, depth, seen, "deque?") if t and self.maybe_deque(p) else None  # by layout
            return dq or (f"<object {p:#x} type@{t:#x}>" if t else f"<? {p:#x}>")
        try:
            return self._render(p, tn, depth, seen)
        except (struct.error, TypeError, ValueError, RecursionError):
            return f"<{tn} {p:#x}>"

    def maybe_deque(self, p: int) -> bool:
        """An object of unreadable type laid out like a non-empty deque whose first items are objects."""
        items = self.deque_items(p)
        return bool(items) and all(self.type_of(x) and (x in self.singletons or self.type_name(x) is not None)
                                   for x in items[:4])

    def _render(self, p: int, tn: str, depth: int, seen: Set[int]) -> str:
        if tn == "str":
            s = self.str_(p, self.max_text)
            return repr(s) if s is not None else f"<str {p:#x}>"
        if tn in ("bytes", "int", "float", "complex"):
            head = self.mem.read(p, 64 + 8 * 8)
            if head is None:
                return f"<{tn} {p:#x}>"
            if tn == "bytes":
                n = struct.unpack_from("<q", head, self.f("bytes_object", "ob_size"))[0]
                raw = self.mem.read(p + self.f("bytes_object", "ob_sval"), min(max(n, 0), self.max_text)) or b""
                return repr(raw) + ("…" if n > self.max_text else "")
            return self.dec.preview(p, tn, head) or f"<{tn} {p:#x}>"
        if tn == "bytearray" and self.f("bytearray_object", "ob_start") is not None:
            n = self.mem.i64(p + self.f("bytearray_object", "ob_size"))
            start = self.mem.ptr(p + self.f("bytearray_object", "ob_start"))
            if n is None or n < 0:
                return f"<bytearray {p:#x}>"
            if n == 0:
                return "bytearray(b'')"
            raw = self.mem.read(start, min(n, self.max_text)) if is_canonical_user_ptr(start) else None
            if raw is None:
                return f"<bytearray {p:#x} len={n}, buffer not readable>"
            note = f" (len={n}, all zero)" if not any(raw) and n <= self.max_text else ""
            return f"bytearray({raw!r}{'…' if n > self.max_text else ''}){note}"
        if tn == "bool":
            return self.singletons.get(p, f"<bool {p:#x}>")
        if p in seen:
            return "…"
        if tn in ("tuple", "list", "set", "frozenset", "dict", "frozendict"):
            if depth <= 0:
                return f"<{tn} {p:#x}>"
            seen = seen | {p}
            if tn in ("dict", "frozendict"):
                parts, n = [], 0
                for k, v in self.dict_items(p, 1 << 16):
                    n += 1
                    if len(parts) < MAX_ITEMS:
                        parts.append(f"{self.render(k, depth - 1, seen)}: {self.render(v, depth - 1, seen)}")
                body = "{" + ", ".join(parts) + (", …" if n > MAX_ITEMS else "") + "}"
                return body if tn == "dict" else f"frozendict({body})"
            items = (self.tuple_items(p) if tn == "tuple" else self.list_items(p) if tn == "list"
                     else self.set_items(p))
            body = ", ".join(self.render(x, depth - 1, seen) for x in items[:MAX_ITEMS])
            more = ", …" if len(items) > MAX_ITEMS else ""
            if tn == "tuple":
                return f"({body}{more}{',' if len(items) == 1 else ''})"
            if tn == "list":
                return f"[{body}{more}]"
            return f"{tn}({{{body}{more}}})" if items else f"{tn}()"
        if tn == DECIMAL:
            text = self.decimal_text(p)
            if text is None:
                return f"<{tn} object {p:#x}>"
            return f"Decimal({text[:self.max_text]!r}{'…' if len(text) > self.max_text else ''})"
        if tn == DEQUE:
            return self._deque(p, depth, seen) or f"<{tn} object {p:#x}>"
        if tn == STRINGIO:
            r = self.stringio_text(p, self.max_text)
            return f"StringIO({r[0]!r}{'…' if r[1] > len(r[0]) else ''})" if r else f"<{tn} object {p:#x}>"
        if tn == BYTESIO and self.f("bytesio_object", "buf") is not None:
            buf, n = self.mem.ptr(p + self.f("bytesio_object", "buf")), self.mem.i64(p + self.f("bytesio_object", "string_size"))
            if n == 0:
                return "BytesIO(b'')"
            raw = self.mem.read(buf + self.f("bytes_object", "ob_sval"), min(n, self.max_text)) \
                if n and 0 < n <= MAX_TEXT_CAP and self.type_name(buf or 0) == "bytes" else None
            return f"BytesIO({raw!r}{'…' if n > self.max_text else ''})" if raw is not None else f"<{tn} object {p:#x}>"
        if tn == "function":
            q = self.str_(self.mem.ptr(p + self.f("function_object", "func_qualname")), 128)
            extra = self.function_defaults(p, depth, seen) + self.function_closure(p, depth - 1, seen) if depth > 0 else ""
            return f"<function {q}{extra}>"
        if tn == "code":
            n = self.str_(self.mem.ptr(p + self.f("code_object", "name")), 128)
            fn = self.str_(self.mem.ptr(p + self.f("code_object", "filename")), 256)
            return f"<code {n} {fn}>"
        if tn == "module":
            n = self.str_(self.mem.ptr(p + self.f("module_object", "md_name")), 128)
            return f"<module {n}>"
        if tn == "type":
            return f"<class {self.types.name(p) or hex(p)}>"
        if tn == "cell":  # a cell can contain itself (c.cell_contents = c): add it to seen
            return f"<cell {self.render(self.mem.ptr(p + self.f('cell_object', 'ob_ref')), depth, seen | {p})}>"
        if tn == "method":
            f_ = self.f("hooks", "method_im_func")
            if f_ is None:
                return "<method>"
            return f"<bound {self.render(self.mem.ptr(p + f_), 0, seen | {p})}>"
        if self.types.is_type_object(p):  # p is itself a type object (metaclass instance)
            return f"<class {self.types.name(p) or hex(p)}>"
        if depth > 0:
            attrs = self.instance_attrs(p)
            if attrs:
                seen = seen | {p}
                body = ", ".join(f"{k}={self.render(v, depth - 1, seen)}" for k, v in attrs[:MAX_ITEMS])
                return f"{tn}({body}{', …' if len(attrs) > MAX_ITEMS else ''})"
        return f"<{tn} object {p:#x}>"
