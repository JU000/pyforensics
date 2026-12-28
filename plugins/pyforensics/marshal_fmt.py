"""Pure-Python reader/writer for CPython's marshal format, parameterised by the
*target* interpreter version (3.8-3.15), so analysis never depends on the
analysing host's own ``marshal`` module (whose code-object layout differs).

Only data-level decoding is done: code objects become ``Code`` records, nothing
is ever executed or turned into a live code object.

Format notes (Python/marshal.c):
  * marshal version 4 (3.4+); version 5 (3.14) adds TYPE_SLICE; version 6 (3.15) adds
    TYPE_FROZENDICT ('}', encoded like a dict).
  * FLAG_REF (0x80) on a type byte appends the object to the reference list;
    ``r`` (TYPE_REF) refers back by index.
  * Code object field order:
      3.8-3.10  argcount posonlyargcount kwonlyargcount nlocals stacksize flags
                code consts names varnames freevars cellvars filename name
                firstlineno lnotab(3.8/3.9) | linetable(3.10)
      3.11+     argcount posonlyargcount kwonlyargcount stacksize flags code
                consts names localsplusnames localspluskinds filename name
                qualname firstlineno linetable exceptiontable
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, List, Optional, Tuple

FLAG_REF = 0x80
MAX_DEPTH = 200
MAX_OBJECTS = 200_000


class MarshalError(ValueError):
    pass


class _Null:
    """TYPE_NULL marker (dict terminator)."""


NULL = _Null()


@dataclass
class Code:
    argcount: int = 0
    posonlyargcount: int = 0
    kwonlyargcount: int = 0
    nlocals: Optional[int] = None
    stacksize: int = 0
    flags: int = 0
    code: bytes = b""
    consts: tuple = ()
    names: tuple = ()
    localsplusnames: tuple = ()  # 3.11+ (<=3.10: varnames + cellvars + freevars)
    localspluskinds: bytes = b""
    varnames: tuple = ()
    freevars: tuple = ()
    cellvars: tuple = ()
    filename: str = ""
    name: str = ""
    qualname: Optional[str] = None
    firstlineno: int = 0
    linetable: bytes = b""
    exceptiontable: bytes = b""

    def walk(self):
        """This code object and all nested code objects (depth first), each once: a stream
        can share one code object many times through FLAG_REF back-references."""
        seen, stack = set(), [self]
        while stack:
            c = stack.pop()
            if id(c) in seen:
                continue
            seen.add(id(c))
            yield c
            stack.extend(x for x in reversed(c.consts) if isinstance(x, Code))


@dataclass
class Slice:
    start: Any
    stop: Any
    step: Any


class FrozenDict(dict):
    """A ``frozendict`` constant (3.15+), kept apart from dict so it is re-marshalled as one."""

    def __repr__(self) -> str:
        return f"frozendict({dict.__repr__(self)})"


@dataclass
class Ref:
    """Unresolved back-reference (only seen if the stream refers to an object still being built)."""
    index: int


def _layout(version: Tuple[int, int]) -> str:
    if version < (3, 8):
        raise MarshalError(f"marshal layout for {version} not supported")
    return "new" if version >= (3, 11) else "old"


class Reader:
    def __init__(self, data: bytes, version: Tuple[int, int]):
        self.data = data
        self.pos = 0
        self.version = tuple(version[:2])
        self.layout = _layout(self.version)
        self.refs: List[Any] = []
        self.count = 0

    # -- primitives --
    def _take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise MarshalError("truncated")
        b = self.data[self.pos : self.pos + n]
        self.pos += n
        return b

    def _byte(self) -> int:
        return self._take(1)[0]

    def _i32(self) -> int:
        return struct.unpack("<i", self._take(4))[0]

    def _len(self) -> int:
        n = self._i32()
        if n < 0 or n > len(self.data) - self.pos:
            # a length can never exceed the remaining bytes (each element >= 1 byte)
            raise MarshalError(f"bad length {n}")
        return n

    def _str(self, n: int, codec: str) -> str:
        raw = self._take(n)
        try:
            return raw.decode(codec, "surrogatepass") if codec == "utf-8" else raw.decode(codec)
        except UnicodeDecodeError as e:
            raise MarshalError(str(e)) from e

    # -- objects --
    def load(self, depth: int = 0) -> Any:
        if depth > MAX_DEPTH:
            raise MarshalError("too deep")
        self.count += 1
        if self.count > MAX_OBJECTS:
            raise MarshalError("too many objects")
        code = self._byte()
        flag = code & FLAG_REF
        t = chr(code & ~FLAG_REF)
        idx = None
        if flag:
            idx = len(self.refs)
            self.refs.append(Ref(idx))

        def done(v):
            if idx is not None:
                self.refs[idx] = v
            return v

        if t == "0":
            return NULL
        if t == "N":
            return done(None)
        if t == "F":
            return done(False)
        if t == "T":
            return done(True)
        if t == "S":
            return done(StopIteration)
        if t == ".":
            return done(Ellipsis)
        if t == "i":
            return done(self._i32())
        if t == "I":
            return done(struct.unpack("<q", self._take(8))[0])
        if t == "l":
            n = self._i32()
            size = abs(n)
            if size > len(self.data) - self.pos or size > MAX_LONG_DIGITS:
                raise MarshalError("bad long size")
            v = 0
            for i in range(size):
                d = struct.unpack("<H", self._take(2))[0]
                if d >= 1 << 15:
                    raise MarshalError("bad long digit")
                v |= d << (15 * i)
            return done(-v if n < 0 else v)
        if t == "g":
            return done(struct.unpack("<d", self._take(8))[0])
        if t == "y":
            re_, im = struct.unpack("<dd", self._take(16))
            return done(complex(re_, im))
        if t == "f":
            return done(float(self._str(self._byte(), "ascii")))
        if t == "x":
            re_ = float(self._str(self._byte(), "ascii"))
            im = float(self._str(self._byte(), "ascii"))
            return done(complex(re_, im))
        if t == "s":
            return done(self._take(self._len()))
        if t in "tu":
            return done(self._str(self._len(), "utf-8"))
        if t in "aA":
            return done(self._str(self._len(), "latin-1"))
        if t in "zZ":
            return done(self._str(self._byte(), "latin-1"))
        if t in "()[<>":
            n = self._byte() if t == ")" else self._len()
            items = [self.load(depth + 1) for _ in range(n)]
            if any(i is NULL for i in items):
                raise MarshalError("NULL in container")
            if t in "()":
                return done(tuple(items))
            if t == "[":
                return done(items)
            try:
                return done(frozenset(items) if t == ">" else set(items))
            except TypeError:  # unhashable placeholder
                return done(tuple(items))
        if t == "{" or (t == "}" and self.version >= (3, 15)):
            d = {} if t == "{" else FrozenDict()
            while True:
                k = self.load(depth + 1)
                if k is NULL:
                    break
                v = self.load(depth + 1)
                try:
                    d[k] = v
                except TypeError:
                    d[repr(k)] = v
            return done(d)
        if t == "r":
            i = self._i32()
            if not 0 <= i < len(self.refs):
                raise MarshalError("bad ref")
            return self.refs[i]
        if t == ":" and self.version >= (3, 14):
            return done(Slice(self.load(depth + 1), self.load(depth + 1), self.load(depth + 1)))
        if t == "c":
            return done(self._code(depth))
        raise MarshalError(f"unknown type {code:#x} at {self.pos - 1}")

    def _code(self, depth: int) -> Code:
        c = Code()
        c.argcount, c.posonlyargcount, c.kwonlyargcount = self._i32(), self._i32(), self._i32()
        if self.layout == "old":
            c.nlocals = self._i32()
        c.stacksize, c.flags = self._i32(), self._i32()
        load = lambda: self.load(depth + 1)  # noqa: E731
        c.code = load()
        c.consts = load()
        c.names = load()
        if self.layout == "old":
            c.varnames, c.freevars, c.cellvars = load(), load(), load()
            c.localsplusnames = tuple(c.varnames or ()) + tuple(c.cellvars or ()) + tuple(c.freevars or ())
        else:
            c.localsplusnames = load()
            c.localspluskinds = load()
        c.filename = load()
        c.name = load()
        if self.layout == "new":
            c.qualname = load()
        c.firstlineno = self._i32()
        c.linetable = load()
        if self.layout == "new":
            c.exceptiontable = load()
        _validate(c)
        return c


# 15-bit digits; building the int is quadratic, and no compiled constant comes near this
# (2**491520), so a larger "long" is corrupt or hostile input.
MAX_LONG_DIGITS = 1 << 15
MAX_OUTPUT = 1 << 25  # bytes written for one .pyc (32 MiB)


def _validate(c: Code) -> None:
    if not isinstance(c.code, bytes) or len(c.code) % 2:
        raise MarshalError("co_code not bytes / odd length")
    if not isinstance(c.consts, tuple) or not isinstance(c.names, tuple):
        raise MarshalError("consts/names not tuples")
    if not all(isinstance(n, str) for n in c.names):
        raise MarshalError("non-str name")
    if not isinstance(c.filename, str) or not isinstance(c.name, str):
        raise MarshalError("filename/name not str")
    if c.qualname is not None and not isinstance(c.qualname, str):
        raise MarshalError("qualname not str")
    for names in (c.localsplusnames, c.varnames, c.freevars, c.cellvars):
        if not isinstance(names, tuple) or not all(isinstance(n, str) for n in names):
            raise MarshalError("local names not a tuple of str")
    if not (0 <= c.argcount < 1 << 16 and 0 <= c.posonlyargcount <= c.argcount and 0 <= c.kwonlyargcount < 1 << 16):
        raise MarshalError("bad arg counts")
    if not 0 <= c.stacksize < 1 << 20 or not 0 <= c.flags < 1 << 28:
        raise MarshalError("bad stacksize/flags")


def loads(data: bytes, version: Tuple[int, int]) -> Tuple[Any, int]:
    """Decode one object; returns ``(object, bytes consumed)``. Raises MarshalError."""
    r = Reader(data, version)
    try:
        obj = r.load()
    except MarshalError:
        raise
    except (TypeError, ValueError, OverflowError, RecursionError, UnicodeError, struct.error, MemoryError) as e:
        # hostile or corrupt streams: e.g. an unhashable item in a frozenset, a non-tuple
        # varnames, absurd nesting
        raise MarshalError(f"malformed stream: {type(e).__name__}") from None
    return obj, r.pos


def looks_like_marshal_code(data: bytes) -> bool:
    """Cheap pre-filter: TYPE_CODE (with or without FLAG_REF) followed by small arg counts."""
    if len(data) < 30 or data[0] not in (ord("c"), ord("c") | FLAG_REF):
        return False
    argc, posonly, kwonly = struct.unpack_from("<iii", data, 1)
    return 0 <= posonly <= argc < 256 and 0 <= kwonly < 256


def pyc_header(magic: int) -> bytes:
    return struct.pack("<H", magic) + b"\r\n"


def strip_pyc(data: bytes, magic: Optional[int]) -> Optional[bytes]:
    """If ``data`` starts with a pyc header of ``magic`` return the marshal payload."""
    if magic is not None and data[:4] == pyc_header(magic) and len(data) > 16:
        return data[16:]
    return None


# ---------------------------------------------------------------- writer --

class Writer:
    """Marshal writer for the target version (no FLAG_REF sharing; always valid)."""

    def __init__(self, version: Tuple[int, int]):
        self.version = tuple(version[:2])
        self.layout = _layout(self.version)
        self.out = bytearray()

    def _i32(self, v: int) -> None:
        self.out += struct.pack("<i", v)

    def dump(self, obj: Any) -> None:
        o = self.out
        if len(o) > MAX_OUTPUT:  # no sharing is written, so a DAG of shared tuples expands
            raise MarshalError("marshal output too large")
        if obj is None:
            o += b"N"
        elif obj is False:
            o += b"F"
        elif obj is True:
            o += b"T"
        elif obj is Ellipsis:
            o += b"."
        elif obj is StopIteration:
            o += b"S"
        elif isinstance(obj, int):
            if -(1 << 31) <= obj < 1 << 31:
                o += b"i"
                self._i32(obj)
            else:
                n, v, digits = obj < 0, abs(obj), []
                while v:
                    digits.append(v & 0x7FFF)
                    v >>= 15
                o += b"l"
                self._i32(-len(digits) if n else len(digits))
                for d in digits:
                    o += struct.pack("<H", d)
        elif isinstance(obj, float):
            o += b"g" + struct.pack("<d", obj)
        elif isinstance(obj, complex):
            o += b"y" + struct.pack("<dd", obj.real, obj.imag)
        elif isinstance(obj, (bytes, bytearray)):
            o += b"s"
            self._i32(len(obj))
            o += bytes(obj)
        elif isinstance(obj, str):
            raw = obj.encode("utf-8", "surrogatepass")
            if obj.isascii() and len(raw) < 256:
                o += b"z" + bytes([len(raw)]) + raw
            else:
                o += b"u"
                self._i32(len(raw))
                o += raw
        elif isinstance(obj, tuple):
            if len(obj) < 256:
                o += b")" + bytes([len(obj)])
            else:
                o += b"("
                self._i32(len(obj))
            for x in obj:
                self.dump(x)
        elif isinstance(obj, list):
            o += b"["
            self._i32(len(obj))
            for x in obj:
                self.dump(x)
        elif isinstance(obj, (set, frozenset)):
            o += b">" if isinstance(obj, frozenset) else b"<"
            self._i32(len(obj))
            # fixed order: set iteration order follows the analysis host's str hash seed, so
            # the same dump would otherwise give different .pyc bytes from run to run
            for x in sorted(obj, key=lambda x: (type(x).__name__, repr(x))):
                self.dump(x)
        elif isinstance(obj, dict):
            o += b"}" if isinstance(obj, FrozenDict) and self.version >= (3, 15) else b"{"
            for k, v in obj.items():
                self.dump(k)
                self.dump(v)
            o += b"0"
        elif isinstance(obj, Slice) and self.version >= (3, 14):
            o += b":"
            self.dump(obj.start)
            self.dump(obj.stop)
            self.dump(obj.step)
        elif isinstance(obj, Code):
            self._code(obj)
        else:
            raise MarshalError(f"cannot marshal {type(obj).__name__}")

    def _code(self, c: Code) -> None:
        self.out += b"c"
        for v in (c.argcount, c.posonlyargcount, c.kwonlyargcount):
            self._i32(v)
        if self.layout == "old":
            self._i32(c.nlocals if c.nlocals is not None else len(c.varnames))
        self._i32(c.stacksize)
        self._i32(c.flags)
        self.dump(bytes(c.code))
        self.dump(tuple(c.consts))
        self.dump(tuple(c.names))
        if self.layout == "old":
            self.dump(tuple(c.varnames))
            self.dump(tuple(c.freevars))
            self.dump(tuple(c.cellvars))
        else:
            self.dump(tuple(c.localsplusnames))
            self.dump(bytes(c.localspluskinds))
        self.dump(c.filename)
        self.dump(c.name)
        if self.layout == "new":
            self.dump(c.qualname if c.qualname is not None else c.name)
        self._i32(c.firstlineno)
        self.dump(bytes(c.linetable))
        if self.layout == "new":
            self.dump(bytes(c.exceptiontable))


def dumps(obj: Any, version: Tuple[int, int]) -> bytes:
    w = Writer(version)
    w.dump(obj)
    return bytes(w.out)


def make_pyc(code: Code, version: Tuple[int, int], magic: int) -> bytes:
    """``.pyc`` image: magic, flags=0, mtime=0, size=0, marshalled code."""
    return pyc_header(magic) + bytes(12) + dumps(code, version)
