"""Code-centric analysis of a CPython process (python.code).

* **Enumeration**: every ``PyCodeObject`` is found by scanning writable memory
  for its type pointer (``&PyCode_Type`` from ``.dynsym``) and validating the
  candidate's layout (name/filename are ``str``, consts/names are ``tuple``,
  sane counts). This finds code objects no matter where they are referenced
  from - or whether they are referenced at all.
* **Reachability**: a code object is *attached* when a live function points to
  it (``func_code``), it is a constant of another attached code object, it is
  executing in a thread's frame chain, or a generator/coroutine embeds it.
  Everything else is *unattached*: code created by ``compile``/``marshal.loads``
  and kept as data, code of deleted functions still pinned by something, etc.
* **Reconstruction**: a code object (with nested constants) is rebuilt from
  memory into a ``marshal_fmt.Code``; 3.11+ adaptive bytecode is
  de-specialised with the target version's ``_PyOpcode_Deopt`` /
  ``_PyOpcode_Caches`` tables, so the result can be written as a ``.pyc`` of
  the target version.
* **Marshal probing**: ``bytes`` and ``bytearray`` objects and raw memory holding marshalled code
  (or a full ``.pyc`` image) are parsed with the version-aware pure-Python
  reader in ``marshal_fmt`` - never with the host's ``marshal``.
"""

from __future__ import annotations

import json
import os
import struct
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from . import freed as freed_mod
from . import mallocobj, marshal_fmt, pymalloc, winheap
from . import paths
from .heapwalk import DictReader
from .memory import Mem, is_canonical_user_ptr
from .objects import Decoder, TypeResolver
from .runtime import RuntimeInfo

MAX_CONSTS = 1 << 18  # distinct constant objects rebuilt for one .pyc

MAX_CODE_UNITS = 1 << 20
MAX_CONSTS = 1 << 16
MAX_FRAMES = 4096
#: marshalled module-level code: TYPE_CODE (with FLAG_REF if the code object was shared
#: when dumped, plain 'c' if its refcount was 1), argcount = posonly = kwonly = 0
MODULE_CODE_PREFIXES = (bytes([ord("c") | 0x80]) + bytes(12), b"c" + bytes(12))

#: filenames CPython itself uses for code without a source file
_BENIGN_SYNTHETIC = ("<frozen ", "<frozen>", "<module>")
#: holder types that own a code object (see CodeAnalyzer.apply_holders)
CYFUNCTION_TYPES = (".cython_function_or_method", "cython_function_or_method", ".cyfunction")
FORWARDREF_TYPES = ("typing.ForwardRef", "annotationlib.ForwardRef")
CYTHON_FILES = (".pyx", ".pxd", ".pxi", "<stringsource>", "(tree fragment)")


@dataclass
class CodeInfo:
    address: int
    state: str  # live | freed
    name: Optional[str]
    qualname: Optional[str]
    filename: Optional[str]
    firstlineno: int
    argcount: int
    flags: int
    code_units: Optional[int]
    reach: Set[str] = field(default_factory=set)  # function|const|frame|generator|lazy-import|cyfunction|forwardref|native-lib
    holders: List[str] = field(default_factory=list)  # types of objects pointing at it (unattached only)
    in_image: bool = False  # lives in the interpreter image's data (frozen/deep-frozen)
    tags: List[str] = field(default_factory=list)

    @property
    def attached(self) -> bool:
        return bool(self.reach) or self.in_image


@dataclass
class MarshalHit:
    address: int  # start of the marshal stream (after any .pyc header)
    source: str  # bytes-object | bytes-pyc | bytearray-object | bytearray-pyc | pyc-image | raw-marshal
    state: str  # live | freed (bytes object refcount) | raw (no object header)
    code: marshal_fmt.Code
    length: int
    raw: bytes  # marshal payload (without .pyc header)


class CodeAnalyzer:
    adaptive = False  # True: rebuild with the bytecode as it is in memory (filecheck compares that)

    def __init__(self, mem: Mem, rt: RuntimeInfo, scan_ranges: Sequence[Tuple[int, int]],
                 image_ranges: Sequence[Tuple[int, int]] = (),
                 file_maps: Sequence[Tuple[int, int, str]] = ()):
        self.mem, self.rt = mem, rt
        self.o = rt.offsets
        self.ranges = list(scan_ranges)
        self.image_ranges = list(image_ranges)
        self.file_maps = list(file_maps)  # (start, end, path) of file-backed writable mappings
        self.types = TypeResolver(mem, rt)
        self.dec = Decoder(mem, rt, self.types)
        self._memo: Dict[int, object] = {}
        self._lost: Optional[List[str]] = None  # partial rebuild (freed code): what could not be read
        self.last_lost: List[str] = []
        self._budget = MAX_CONSTS
        self.ob_type = self.types.ob_type
        sym = self.types.sym
        self.t_code = sym("PyCode_Type")
        self.t_func = sym("PyFunction_Type")
        self.t_bytes = sym("PyBytes_Type")
        self.t_bytearray = sym("PyByteArray_Type")
        self.t_tuple = sym("PyTuple_Type")
        self.gen_types = [a for a in (sym("PyGen_Type"), sym("PyCoro_Type"), sym("PyAsyncGen_Type")) if a]
        self.singletons = {a: v for a, v in (
            (sym("_Py_NoneStruct"), None), (sym("_Py_TrueStruct"), True), (sym("_Py_FalseStruct"), False),
            (sym("_Py_EllipsisObject"), Ellipsis),
        ) if a}
        self.magic = self.o.get("opcode_meta", "magic_number") if self.o else None
        self.pool_layout = pymalloc.layout_for(rt)
        self.header_offsets = freed_mod.header_offsets(rt)  # object start inside a block (GC head, pre-header)
        self.pyobject_size = self._f("pyobject", "size")
        self.pool_size = self.pool_layout.pool_size if self.pool_layout else None
        self.dicts = DictReader(mem, rt)
        self.tp_dict = self._f("type_object", "tp_dict")
        self.deopt = {int(k): v for k, v in (self.o.fields.get("opcode_deopt") or {}).items()} if self.o else {}
        self.caches = {int(k): v for k, v in (self.o.fields.get("opcode_caches") or {}).items()} if self.o else {}

    def _f(self, s: str, f: str) -> Optional[int]:
        return self.o.get(s, f) if self.o else None

    # ------------------------------------------------------------- scanning --
    def objects_of_type(self, type_addr: Optional[int]) -> Iterator[int]:
        """Header addresses of objects whose ``ob_type`` is ``type_addr`` (8-aligned hits)."""
        if not type_addr:
            return
        pat = struct.pack("<Q", type_addr)
        seen = set()
        for lo, hi in self.ranges:
            for hit in self.mem.reader.find_all(pat, lo, hi):
                if hit % 8:
                    continue
                obj = hit - self.ob_type
                if obj not in seen:
                    seen.add(obj)
                    yield obj

    def _in_image(self, addr: int) -> bool:
        return any(lo <= addr < hi for lo, hi in self.image_ranges)

    def _refcnt_state(self, addr: int) -> Optional[str]:
        rc = self.mem.u64(addr)
        if rc is None:
            return None
        if rc == 0 or (is_canonical_user_ptr(rc) and rc >= 0x1_0000_0000):
            return "freed"
        return "live"

    def _is_type(self, addr: Optional[int], type_addr: Optional[int]) -> bool:
        return is_canonical_user_ptr(addr) and type_addr is not None and self.mem.ptr(addr + self.ob_type) == type_addr

    def read_code(self, addr: int) -> Optional[CodeInfo]:
        """Validate and summarise a code object candidate."""
        o = self.o
        if o is None or self.t_code is None:
            return None
        size = o.get("code_object", "size")
        head = self.mem.read(addr, size) if size else None
        if head is None:
            return None
        g = lambda f, fmt="<Q": struct.unpack_from(fmt, head, self._f("code_object", f))[0]  # noqa: E731
        try:
            argc, flags, line = g("argcount", "<i"), g("flags", "<i"), g("firstlineno", "<i")
            consts, names = g("consts"), g("names")
            name_p, file_p = g("name"), g("filename")
            qual_p = g("qualname") if self._f("code_object", "qualname") is not None else None
            units = g("ob_size", "<q") if self._f("code_object", "ob_size") is not None else None
        except (struct.error, TypeError):
            return None
        if not (0 <= argc < 1 << 16 and 0 <= flags < 1 << 28 and 0 <= line < 1 << 24):
            return None
        if units is not None and not 0 < units < MAX_CODE_UNITS:
            return None
        if not (self._is_type(consts, self.t_tuple) and self._is_type(names, self.t_tuple)):
            return None
        name, filename = self.dec.str_at(name_p, 256), self.dec.str_at(file_p, 1024)
        if name is None or filename is None:
            return None
        state = self._refcnt_state(addr) or "live"
        return CodeInfo(addr, state, name, self.dec.str_at(qual_p, 512) if qual_p else None, filename,
                        line, argc, flags, units, in_image=self._in_image(addr))

    # --------------------------------------------------------- reachability --
    def _tuple_items(self, tup: int, limit: int = MAX_CONSTS) -> List[int]:
        n = self.mem.i64(tup + self._f("tuple_object", "ob_size"))
        if n is None or not 0 <= n <= limit:
            return []
        raw = self.mem.read(tup + self._f("tuple_object", "ob_item"), 8 * n) if n else b""
        return list(struct.unpack(f"<{n}Q", raw)) if raw else []

    def _frame_codes(self) -> Set[int]:
        out: Set[int] = set()
        prev, exe = self._f("interpreter_frame", "previous"), self._f("interpreter_frame", "executable")
        tag = self._f("stackref", "tag_mask")
        if prev is None or exe is None or tag is None:
            return out
        for interp in self.rt.interpreters:
            for th in interp.threads:
                cur, seen = th.current_frame, set()
                while is_canonical_user_ptr(cur) and cur not in seen and len(seen) < MAX_FRAMES:
                    seen.add(cur)
                    c = self.mem.ptr(cur + exe)
                    if c:
                        out.add(c & ~tag)  # 3.14+: tagged _PyStackRef
                    cur = self.mem.ptr(cur + prev)
        return out

    def malloc_freed(self, mappings, known: Set[int], heaps=None) -> List[CodeInfo]:
        """Freed code objects in glibc chunks (3.11+, where the bytecode is inline and a code
        object over 512 bytes - typically a module's ``<module>`` code - is a malloc chunk).

        A freed chunk loses ``ob_refcnt`` / ``ob_type`` (tcache next/key, bin fd/bk) and, in a
        large bin, also ``ob_size`` / ``co_consts`` (fd_nextsize/bk_nextsize), so the object is
        recognised by structure at the chunk start: ``co_names`` a tuple, name / qualname /
        filename strings, ``co_linetable`` bytes, sane counts, and ``ob_size`` (if intact)
        matching the chunk size.

        ``heaps`` (Windows): the NT heaps of the process. Free back-end blocks lose the same
        16 bytes (the free-list links); see ``winheap``. Freed code in LFH blocks keeps its type
        pointer and is found by the type-pointer scan."""
        o = self.o
        if o is None or self._f("code_object", "co_code_adaptive") is None or self._f("code_object", "ob_size") is None:
            return []
        size = o.get("code_object", "size")
        inline = self._f("code_object", "co_code_adaptive")
        if heaps is not None:
            return self._nt_freed(heaps, known, size, inline)
        heap = mallocobj.GlibcHeap(self.mem)
        out = []
        for start, end in heap.heap_ranges(mappings):
            for p, csz in heap.walk(start, end):
                if csz < mallocobj.req2size(mallocobj.SMALL_REQUEST_THRESHOLD + 1):
                    continue
                obj = p + 16
                if obj not in known and self.mem.ptr(obj + self.ob_type) != self.t_code:
                    ci = self._read_code_chunk(obj, csz, size, inline)
                    if ci is not None:
                        out.append(ci)
                if heap.certainly_free(p, csz, end):
                    out += self._inside_free(p, min(csz, mallocobj.MAX_INSIDE), known, size, inline)
        return out

    def _nt_freed(self, heaps, known: Set[int], size: int, inline: int) -> List[CodeInfo]:
        """Freed code objects in free NT heap back-end blocks: at the block start, and inside it
        where a merged block's old header still decodes (checksum)."""
        floor = mallocobj.req2size(mallocobj.SMALL_REQUEST_THRESHOLD + 1)
        out: List[CodeInfo] = []
        for heap in heaps:
            g = heap.entry.length
            for p, h in winheap.walk(self.mem, heap):
                if h.busy or h.size < floor:
                    continue
                obj = p + g
                if obj not in known and self.mem.ptr(obj + self.ob_type) != self.t_code:
                    ci = self._read_code_chunk(obj, h.size, size, inline)
                    if ci is not None:
                        out.append(ci)
                csz, q = min(h.size, mallocobj.MAX_INSIDE), 2 * g
                while q + size <= csz:
                    span = min(mallocobj.BLOCK, csz - q)
                    data = self.mem.read(p + q - g, span + g)
                    if data is None:
                        q += span
                        continue
                    for i in range(0, span, g):
                        inner = winheap.decode_old(heap, data[i:i + g])
                        if inner is None or inner.size < floor or q + i + inner.size > csz:
                            continue
                        cand = p + q + i
                        if cand in known:
                            continue
                        ci = self._read_code_chunk(cand, inner.size, size, inline)
                        if ci is not None:
                            out.append(ci)
                    q += span
        return out

    def _inside_free(self, p: int, csz: int, known: Set[int], size: int, inline: int) -> List[CodeInfo]:
        """Code objects whose chunks were merged into the free chunk at ``p``: each kept its
        own size word, so candidates are 16-aligned offsets preceded by a plausible size."""
        out, q = [], 48
        floor = mallocobj.req2size(mallocobj.SMALL_REQUEST_THRESHOLD + 1)
        while q + size <= csz:
            span = min(mallocobj.BLOCK, csz - q)
            data = self.mem.read(p + q - 8, span + 8)
            if data is None:
                q += span
                continue
            for i in range(0, span, 16):
                w = struct.unpack_from("<Q", data, i)[0]
                inner = w & ~7
                if w & 2 or inner < floor or inner % 16 or q + i - 16 + inner > csz:
                    continue
                obj = p + q + i
                if obj in known:
                    continue
                ci = self._read_code_chunk(obj, inner, size, inline)
                if ci is not None:
                    out.append(ci)
            q += span
        return out

    def _read_code_chunk(self, obj: int, csz: int, size: int, inline: int) -> Optional[CodeInfo]:
        head = self.mem.read(obj, size)
        if head is None:
            return None
        g = lambda f, fmt="<Q": struct.unpack_from(fmt, head, self._f("code_object", f))[0]  # noqa: E731
        try:
            argc, flags, line = g("argcount", "<i"), g("flags", "<i"), g("firstlineno", "<i")
            names, name_p, file_p, qual_p = g("names"), g("name"), g("filename"), g("qualname")
            units, consts = g("ob_size", "<q"), g("consts")
            lt = g("linetable") if self._f("code_object", "linetable") is not None else None
        except (struct.error, TypeError):
            return None
        if not (0 <= argc < 1 << 16 and 0 <= flags < 1 << 28 and 0 < line < 1 << 24):
            return None
        if self._f("code_object", "names") < 32 or not self._is_type(names, self.t_tuple):
            return None  # co_names must lie past the overwritten words
        if lt is not None and not self._is_type(lt, self.t_bytes):
            return None
        for f, t in (("exceptiontable", self.t_bytes), ("localsplusnames", self.t_tuple),
                     ("localspluskinds", self.t_bytes)):
            if self._f("code_object", f) is not None and not self._is_type(g(f), t):
                return None
        if 0 < units < MAX_CODE_UNITS:
            total = inline + 2 * units
            if not mallocobj.chunk_fits(csz | 1, total, coalesced_ok=True) or csz > mallocobj.req2size(total) + 4096:
                return None
        elif not (units == 0 or is_canonical_user_ptr(units)):  # large bin: fd_nextsize
            return None
        else:
            units = None
        if not (consts == 0 or self._is_type(consts, self.t_tuple) or is_canonical_user_ptr(consts)):
            return None
        name, filename = self.dec.str_at(name_p, 256), self.dec.str_at(file_p, 1024)
        qual = self.dec.str_at(qual_p, 512)
        if name is None or filename is None or qual is None or not name.isidentifier() and not name.startswith("<"):
            return None
        if qual != name and not qual.endswith("." + name):  # co_qualname ends with co_name
            return None
        return CodeInfo(obj, "freed", name, qual, filename, line, argc, flags, units)

    def analyse(self, mappings=None, heaps=None) -> List[CodeInfo]:
        codes: Dict[int, CodeInfo] = {}
        for addr in self.objects_of_type(self.t_code):
            ci = self.read_code(addr)
            if ci is not None:
                codes[addr] = ci
        if mappings is not None:
            for ci in self.malloc_freed(mappings, set(codes), heaps):
                codes[ci.address] = ci
        # functions
        fc = self._f("function_object", "func_code")
        if fc is not None:
            for f in self.objects_of_type(self.t_func):
                if self._refcnt_state(f) != "live":
                    continue
                c = self.mem.ptr(f + fc)
                if c in codes:
                    codes[c].reach.add("function")
        # frames
        for c in self._frame_codes():
            if c in codes:
                codes[c].reach.add("frame")
        # generators / coroutines: any word of the object pointing at a code object
        for t in self.gen_types:
            for g in self.objects_of_type(t):
                raw = self.mem.read(g, 512) or b""
                for (w,) in struct.iter_unpack("<Q", raw[: len(raw) // 8 * 8]):
                    w &= ~7
                    if w in codes:
                        codes[w].reach.add("generator")
        # 3.15+ lazy imports (PEP 810): a ``lazy_import`` placeholder keeps the code object that
        # declared it (``lz_code``, for error locations), so a module's ``<module>`` code stays
        # alive after the import. The struct is private to lazyimportobject.c, so the code pointer
        # is found among the object's words (``tp_basicsize`` of the type), not at an offset.
        t_lazy = self.types.sym("PyLazyImport_Type")
        bs_off = self._f("type_object", "tp_basicsize")
        size = self.mem.i64(t_lazy + bs_off) if t_lazy and bs_off is not None else None
        if size and 0 < size <= 256:
            for lz in self.objects_of_type(t_lazy):
                if self._refcnt_state(lz) != "live":
                    continue
                raw = self.mem.read(lz, size) or b""
                for (w,) in struct.iter_unpack("<Q", raw[: len(raw) // 8 * 8]):
                    if w in codes:
                        codes[w].reach.add("lazy-import")
        # nested constants of attached / image code (fixpoint over the const graph)
        work = [a for a, c in codes.items() if c.attached and c.state == "live"]
        done: Set[int] = set()
        while work:
            a = work.pop()
            if a in done:
                continue
            done.add(a)
            consts = self.mem.ptr(a + self._f("code_object", "consts"))
            for item in self._tuple_items(consts) if consts else []:
                if item in codes:
                    codes[item].reach.add("const")
                    work.append(item)
        for c in codes.values():
            c.tags = self.tags(c)
        return sorted(codes.values(), key=lambda c: c.address)

    @staticmethod
    def tags(c: CodeInfo) -> List[str]:
        t = []
        if c.state == "freed":
            t.append("freed")
        elif not c.attached:
            t.append("unattached")
        fn = c.filename or ""
        if fn.startswith("<") and not fn.startswith(_BENIGN_SYNTHETIC) and "forwardref" not in c.reach:
            t.append("synthetic-filename")
        return t

    # ------------------------------------------------------------ holders --
    def _object_containing(self, p: int) -> Optional[int]:
        """Header of the live object whose body holds the pointer word at ``p``: the
        pymalloc block around ``p`` (object at the block start or after a 16/32-byte
        GC / pre-header), or for larger allocations the closest preceding header."""
        lay = self.pool_layout
        pl = None
        if lay is not None:
            pool = p & ~(lay.pool_size - 1)
            raw = self.mem.read(pool, lay.overhead)
            pl = pymalloc.parse_pool_header(raw, pool, lay) if raw else None
        if pl is not None and pl.first_block <= p:
            blk = pl.first_block + (p - pl.first_block) // pl.block_size * pl.block_size
            cands = [blk + k for k in self.header_offsets if blk + k + self.pyobject_size <= p]
        else:
            cands = [p - 8 * k for k in range(2, 33)]
        for obj in cands:
            rc = self.mem.u64(obj)
            if rc is None or not 0 < rc < 1 << 32:
                continue
            if self.types.name(self.mem.ptr(obj + self.ob_type)) is not None:
                return obj
        return None

    def type_label(self, t: int) -> str:
        name = self.types.name(t) or "?"
        if self.types.is_builtin(t) or "." in name or self.tp_dict is None:
            return name
        d = self.mem.ptr(t + self.tp_dict)
        mod = None
        if is_canonical_user_ptr(d):
            for k, v in self.dicts.items(d, 256):
                if self.dec.str_at(k, 64) == "__module__":
                    mod = self.dec.str_at(v, 256)
                    break
        return f"{mod}.{name}" if mod else name

    def holders(self, targets: Iterable[int], limit: int = 8) -> Dict[int, List[str]]:
        """Types of the live objects whose body points at each target (one multi-pattern
        pass over writable memory)."""
        want = {struct.pack("<Q", t): t for t in targets}
        out: Dict[int, List[str]] = {t: [] for t in want.values()}
        if not want:
            return out
        for lo, hi in self.ranges:
            for hit, pat in self.mem.reader.find_any(list(want), lo, hi):
                t = want.get(bytes(pat))
                if hit % 8 or t is None or len(out[t]) >= limit:
                    continue
                obj = self._object_containing(hit)
                if obj is not None and obj != t:
                    lbl = self.type_label(self.mem.ptr(obj + self.ob_type))
                elif obj is None:
                    path = next((pth for s0, e0, pth in self.file_maps if s0 <= hit < e0), None)
                    lbl = f"native:{path}" if path else "native:anonymous"
                else:
                    continue
                if lbl not in out[t]:
                    out[t].append(lbl)
        return out

    def _has_nested_code(self, addr: int) -> bool:
        consts = self.mem.ptr(addr + self._f("code_object", "consts"))
        return any(self._is_type(i, self.t_code) for i in (self._tuple_items(consts) if consts else []))

    def apply_holders(self, codes: List[CodeInfo], held: Dict[int, List[str]], lib_tier=None) -> None:
        """Re-classify unattached code held by objects that legitimately own code:

        * Cython function objects (``cython_function_or_method`` / ``cyfunction``) keep a
          code object for introspection the way a Python function does (``cyfunction``);
        * ``typing.ForwardRef`` / ``annotationlib.ForwardRef`` cache the compiled
          annotation expression (``compile(arg, '<string>', 'eval')``) - accepted only for
          a module-level code object without nested code, i.e. a bare expression
          (``forwardref``);
        * native references: from the writable data of an extension module (``.so``) in
          the stdlib / an installed package (``native-lib``: e.g. Cython's static code
          table), or from anonymous native memory for code with Cython's file names
          (``*.pyx``, ``<stringsource>``, ``(tree fragment)``: Cython module state).
        Anything else keeps ``unattached`` and shows its holders. Holder labels and file
        names can be forged, so this is triage: ``--all`` still lists these objects."""
        for c in codes:
            hs = held.get(c.address) or []
            if c.attached or c.state != "live" or not hs:
                continue
            if any(h.endswith(CYFUNCTION_TYPES) for h in hs):
                c.reach.add("cyfunction")
            elif (any(h in FORWARDREF_TYPES for h in hs) and c.name == "<module>"
                  and not self._has_nested_code(c.address)):
                c.reach.add("forwardref")
            elif lib_tier and any(h.startswith("native:/") and lib_tier(h[7:]) for h in hs):
                c.reach.add("native-lib")
            elif "native:anonymous" in hs and (c.filename or "").endswith(CYTHON_FILES):
                c.reach.add("native-lib")
            c.tags = self.tags(c)
            c.holders = hs

    def pointer_refs(self, targets: Iterable[int], limit: int = 64) -> Dict[int, int]:
        """How many 8-aligned words in writable memory point at each target (bounded)."""
        out: Dict[int, int] = {}
        for t in targets:
            pat, n = struct.pack("<Q", t), 0
            for lo, hi in self.ranges:
                for hit in self.mem.reader.find_all(pat, lo, hi):
                    if hit % 8 == 0:
                        n += 1
                        if n >= limit:
                            break
                if n >= limit:
                    break
            out[t] = n
        return out

    # ------------------------------------------------------- reconstruction --
    def value_at(self, addr: int, depth: int = 0):
        """Rebuild a constant (str/bytes/int/float/tuple/frozenset/code/singletons) from memory.

        Memoised per address: constants can share sub-objects (a DAG), which a plain
        recursive rebuild would expand exponentially."""
        if addr in self._memo:
            return self._memo[addr]
        self._budget -= 1
        if self._budget < 0:
            raise marshal_fmt.MarshalError("too many constants")
        v = self._value_at(addr, depth)
        self._memo[addr] = v
        return v

    def _value_at(self, addr: int, depth: int):
        if depth > 64:
            raise marshal_fmt.MarshalError("constant nesting too deep")
        if addr in self.singletons:
            return self.singletons[addr]
        t = self.mem.ptr(addr + self.ob_type)
        name = self.types.name(t)
        if name == "str":
            head = self.mem.read(addr, 64)
            # limit = the decoder's own length cap, so the result is never cut short
            s = self.dec.decode_str(addr, head, 1 << 24) if head else None
            if s is None:
                raise marshal_fmt.MarshalError(f"unreadable str at {addr:#x}")
            return s
        if name == "bytes":
            n = self.mem.i64(addr + self._f("bytes_object", "ob_size"))
            if n is None or not 0 <= n < 1 << 26:
                raise marshal_fmt.MarshalError(f"bad bytes at {addr:#x}")
            data = self.mem.read(addr + self._f("bytes_object", "ob_sval"), n) if n else b""
            if data is None:
                raise marshal_fmt.MarshalError(f"unreadable bytes at {addr:#x}")
            return data
        if name in ("int", "bool"):
            if name == "bool":
                return bool(self.dec._long(self.mem.read(addr, 64) or b"") not in (None, "0"))
            blk = self.mem.read(addr, 64 + 4 * 64)
            v = self.dec._long(blk) if blk else None
            if v is None:
                raise marshal_fmt.MarshalError(f"bad int at {addr:#x}")
            return int(v)
        if name == "float":
            return struct.unpack("<d", self.mem.read(addr + self._f("float_object", "ob_fval"), 8))[0]
        if name == "tuple":
            return self._tuple_value(addr, depth)
        if name == "code":
            return self.rebuild(addr, depth + 1)
        if name == "frozenset":  # e.g. `x in {"a", "b"}`
            return frozenset(self.value_at(k, depth + 1) for k in self._set_keys(addr))
        if name == "complex" and self._f("complex_object", "cval") is not None:
            raw = self.mem.read(addr + self._f("complex_object", "cval"), 16)
            if raw is None:
                raise marshal_fmt.MarshalError(f"unreadable complex at {addr:#x}")
            return complex(*struct.unpack("<dd", raw))
        if name == "slice" and self._f("slice_object", "start") is not None:
            # 3.14+ folds constant slices (x[1:2]) into co_consts; marshal TYPE_SLICE
            if self.rt.version is not None and (self.rt.version.major, self.rt.version.minor) < (3, 14):
                raise marshal_fmt.MarshalError("slice constant before 3.14 (not marshallable)")
            return marshal_fmt.Slice(*(self.value_at(self.mem.ptr(addr + self._f("slice_object", f)) or 0, depth + 1)
                                       for f in ("start", "stop", "step")))
        raise marshal_fmt.MarshalError(f"unsupported constant type {name!r} at {addr:#x}")

    def _tuple_value(self, addr: int, depth: int) -> tuple:
        items = self._tuple_items(addr)
        if self._lost is None:
            return tuple(self.value_at(i, depth + 1) for i in items)
        # Partial rebuild of freed code. A tuple on CPython's tuple free list (<= 3.13) keeps
        # ob_refcnt 0 and reuses ob_item[0] as the link to the next free tuple (NULL at the
        # end), so that slot no longer holds the constant; other items may point to objects
        # that were freed and reused. Such items become LOST instead of failing the dump.
        link = bool(items) and self.mem.i64(addr) == 0 and self._is_free_tuple_link(items[0])
        out = []
        for k, it in enumerate(items):
            if k == 0 and link:
                self._lost.append(f"{addr:#x}[0] (free-list link)")
                out.append(LOST)
                continue
            try:
                out.append(self.value_at(it, depth + 1))
            except marshal_fmt.MarshalError as e:
                self._lost.append(f"{addr:#x}[{k}] ({e})")
                out.append(LOST)
        return tuple(out)

    def _is_free_tuple_link(self, p: int) -> bool:
        if not p:
            return True
        if p in self.singletons or not is_canonical_user_ptr(p):
            return False
        return self.types.name(self.mem.ptr(p + self.ob_type)) == "tuple" and self.mem.i64(p) == 0

    def _set_keys(self, addr: int) -> List[int]:
        mask, table = self.mem.i64(addr + self._f("set_object", "mask")), self.mem.ptr(addr + self._f("set_object", "table"))
        used = self.mem.i64(addr + self._f("set_object", "used"))
        es, ek = self._f("set_object", "entry_size"), self._f("set_object", "entry_key")
        if None in (mask, used, es, ek) or not 0 <= mask < 1 << 16 or not is_canonical_user_ptr(table):
            raise marshal_fmt.MarshalError(f"bad frozenset at {addr:#x}")
        raw = self.mem.read(table, (mask + 1) * es)
        if raw is None:
            raise marshal_fmt.MarshalError(f"unreadable frozenset table at {addr:#x}")
        dummy = self.types.sym("_PySet_Dummy")
        keys = [k for k in (struct.unpack_from("<Q", raw, i * es + ek)[0] for i in range(mask + 1))
                if k and k != dummy and is_canonical_user_ptr(k)]
        if len(keys) != used:
            raise marshal_fmt.MarshalError(f"frozenset at {addr:#x}: {len(keys)} keys, used={used}")
        return keys

    def bytecode(self, addr: int) -> bytes:
        if self._f("code_object", "co_code") is not None:  # <=3.10: bytes object
            return self.value_at(self.mem.ptr(addr + self._f("code_object", "co_code")))
        n = self.mem.i64(addr + self._f("code_object", "ob_size"))
        raw = self.mem.read(addr + self._f("code_object", "co_code_adaptive"), 2 * n) if n else None
        if raw is None:
            raise marshal_fmt.MarshalError("unreadable bytecode")
        return raw if self.adaptive else deopt(raw, self.deopt, self.caches)

    def _bytecode_field(self, addr: int) -> bytes:
        """Bytecode, or in a partial rebuild ``b''`` when it is gone: up to 3.10 ``co_code`` is
        a separate bytes object, which a freed code object may no longer point to (freed or
        reused as another type). The constants and names are still written."""
        try:
            b = self.bytecode(addr)
        except marshal_fmt.MarshalError as e:
            if self._lost is None:
                raise
            self._lost.append(f"{BYTECODE_LOST} ({e})")
            return b""
        if not isinstance(b, bytes) and self._lost is not None:
            self._lost.append(f"{BYTECODE_LOST} (co_code is {type(b).__name__})")
            return b""
        if isinstance(b, bytes) and not self.adaptive and not caches_fit(b, self.caches):
            # overwritten bytecode; written as is, the .pyc would crash the loading interpreter
            if self._lost is None:
                raise marshal_fmt.MarshalError("bytecode does not fit its inline caches")
            self._lost.append(f"{BYTECODE_LOST} (instructions overrun the bytecode: overwritten)")
            return b""
        return b

    def rebuild(self, addr: int, depth: int = 0) -> marshal_fmt.Code:
        g = lambda f: self.mem.ptr(addr + self._f("code_object", f))  # noqa: E731
        i = lambda f: self.mem.i32(addr + self._f("code_object", f))  # noqa: E731
        v = lambda f: self._field(g(f), f, depth)  # noqa: E731
        c = marshal_fmt.Code(
            argcount=i("argcount"), posonlyargcount=i("posonlyargcount"), kwonlyargcount=i("kwonlyargcount"),
            nlocals=i("nlocals"), stacksize=i("stacksize"), flags=i("flags"), code=self._bytecode_field(addr),
            consts=v("consts"), names=v("names"), filename=v("filename"), name=v("name"),
            firstlineno=i("firstlineno"), linetable=v("linetable") if self._f("code_object", "linetable") else v("lnotab"),
        )
        if self._f("code_object", "qualname") is not None:
            c.qualname = v("qualname")
            c.localsplusnames = v("localsplusnames")
            c.localspluskinds = v("localspluskinds")
            c.exceptiontable = v("exceptiontable")
        else:
            c.varnames, c.freevars, c.cellvars = v("varnames"), v("freevars"), v("cellvars")
        if self._lost is not None:
            nlp = i("nlocalsplus") if self._f("code_object", "nlocalsplus") is not None else None
            ver = self.rt.version if self.rt is not None else None
            self._sanitize(c, nlp, operand_extent(c.code, opcode_table(ver), self.caches) if ver else None)
        _check_types(c, empty_code_ok=self._lost is not None)
        return c

    def _sanitize(self, c: marshal_fmt.Code, nlocalsplus: Optional[int] = None,
                  operands: Optional[Tuple[int, int]] = None) -> None:
        """Partial rebuild: replace fields and names that freed / reused memory turned into
        the wrong type, so the result still passes ``_check_types``; fill tuples that came
        back shorter than the bytecode's operands need (``operands`` = number of
        co_consts / co_names entries the bytecode refers to, see ``operand_extent``)."""
        for f, t in _WANT.items():
            if f != "code" and not isinstance(getattr(c, f), t):
                self._lost.append(f"co_{f} (is {type(getattr(c, f)).__name__})")
                setattr(c, f, _FIELD_DEFAULT.get(f, LOST))
        v311 = self._f("code_object", "qualname") is not None  # by layout: a freed pointer may read as None
        if v311 and not isinstance(c.qualname, str):
            self._lost.append("co_qualname")
            c.qualname = LOST
        for f in ("names", "localsplusnames", "varnames", "freevars", "cellvars"):
            vals = getattr(c, f)
            bad = [k for k, n in enumerate(vals) if not isinstance(n, str)]
            if bad:
                self._lost.extend(f"co_{f}[{k}] (not str)" for k in bad)
                setattr(c, f, tuple(LOST if k in bad else n for k, n in enumerate(vals)))
        if v311:  # one kind byte per localsplus name
            nargs = c.argcount + c.kwonlyargcount + bool(c.flags & 0x04) + bool(c.flags & 0x08)
            names, kinds = tuple(c.localsplusnames), bytes(c.localspluskinds)
            plausible = sum(1 for k in kinds if k & CO_FAST_LOCAL) >= nargs
            if kinds and plausible and len(names) != len(kinds):
                # the kinds decide the frame layout: keep them, pad / cut the names to match
                self._lost.append(f"co_localsplusnames (len {len(names)}, kinds {len(kinds)})")
                c.localsplusnames = (names + (LOST,) * len(kinds))[:len(kinds)]
            elif not plausible or (names and not kinds):
                # kinds lost or from a reused block (fewer locals than arguments): keep the
                # names, at least one slot per argument, each a plain local (CO_FAST_LOCAL)
                n = max(len(names), nargs)
                self._lost.append(f"co_localspluskinds (len {len(kinds)}, {len(names)} names, {nargs} arguments)")
                c.localsplusnames = names + (LOST,) * (n - len(names))
                c.localspluskinds = bytes([CO_FAST_LOCAL]) * n
            # The slot count is an int inside the code object itself and outlives the
            # freed names / kinds objects: fill the missing slots, so the bytecode's local
            # variable operands stay in range (dis and the frame layout need them).
            have = len(c.localsplusnames)
            if nlocalsplus is not None and have < nlocalsplus <= MAX_LOCALSPLUS \
                    and len(c.localspluskinds) == have:
                self._lost.append(f"co_localsplusnames (slots {have}..{nlocalsplus - 1} of {nlocalsplus})")
                c.localsplusnames = tuple(c.localsplusnames) + (LOST,) * (nlocalsplus - have)
                c.localspluskinds = bytes(c.localspluskinds) + bytes([CO_FAST_LOCAL]) * (nlocalsplus - have)
        elif c.nlocals is not None and len(c.varnames) < c.nlocals <= MAX_LOCALSPLUS:
            # <= 3.10: co_nlocals is the same kind of inline count
            self._lost.append(f"co_varnames (slots {len(c.varnames)}..{c.nlocals - 1} of {c.nlocals})")
            c.varnames = tuple(c.varnames) + (LOST,) * (c.nlocals - len(c.varnames))
        if operands:
            for f, need in zip(("consts", "names"), operands):
                have = len(getattr(c, f))
                if have < need:  # the tuple was lost or cut: the bytecode still indexes it
                    self._lost.append(f"co_{f} (items {have}..{need - 1} referenced by the bytecode)")
                    setattr(c, f, tuple(getattr(c, f)) + (LOST,) * (need - have))

    def _field(self, p: int, field: str, depth: int):
        try:
            return self.value_at(p, depth)
        except marshal_fmt.MarshalError as e:
            if self._lost is None:
                raise
            self._lost.append(f"co_{field} ({e})")
            return _FIELD_DEFAULT.get(field, LOST)

    def to_pyc(self, addr: int, partial: bool = False) -> bytes:
        """``.pyc`` image of the code object at ``addr``.

        ``partial`` (for freed code objects): constants, names and fields that can no longer
        be read become the placeholder ``LOST`` (``''`` / ``()`` for bytes / tuple fields)
        instead of failing the dump; ``last_lost`` lists them. The placeholders keep the
        bytecode and everything that survived loadable and disassemblable. Values read from
        freed memory may still come from a reused block."""
        if self.magic is None:
            raise marshal_fmt.MarshalError("no pyc magic for this version")
        ver = (self.rt.version.major, self.rt.version.minor)
        self._memo, self._budget = {}, MAX_CONSTS
        self._lost = [] if partial else None
        try:
            return marshal_fmt.make_pyc(self.rebuild(addr), ver, self.magic)
        finally:
            self.last_lost = self._lost or []
            self._memo, self._lost = {}, None

    # -------------------------------------------------------------- marshal --
    def _byte_buffers(self) -> Iterator[Tuple[int, int, int, str]]:
        """``(object, data address, length, kind)`` of every ``bytes`` and ``bytearray``. The bytearrays
        come last: from 3.15 on their data is a ``bytes`` object, and the outer object is the better name."""
        size, data = self._f("bytes_object", "ob_size"), self._f("bytes_object", "ob_sval")
        for b in self.objects_of_type(self.t_bytes):
            yield b, b + data, self.mem.i64(b + size), "bytes"
        size, data = self._f("bytearray_object", "ob_size"), self._f("bytearray_object", "ob_start")
        if size is None or data is None:
            return
        for b in self.objects_of_type(self.t_bytearray):
            start = self.mem.ptr(b + data)
            if is_canonical_user_ptr(start):
                yield b, start, self.mem.i64(b + size), "bytearray"

    def marshal_hits(self) -> List[MarshalHit]:
        ver = (self.rt.version.major, self.rt.version.minor)
        hits: Dict[int, MarshalHit] = {}
        for b, start, n, kind in self._byte_buffers():
            if n is None or not 30 <= n < 1 << 24:
                continue
            head = self.mem.read(start, 16)
            if head is None:
                continue
            payload_at, source = start, f"{kind}-object"
            if self.magic is not None and head[:4] == marshal_fmt.pyc_header(self.magic):
                payload_at, n, source = start + 16, n - 16, f"{kind}-pyc"  # importlib get_data() buffer shape
            elif not marshal_fmt.looks_like_marshal_code(head + bytes(16)):
                continue
            data = self.mem.read(payload_at, n)
            hit = self._try(data, payload_at, source, self._refcnt_state(b) or "live", ver)
            if hit:
                hits[payload_at] = hit
        # Raw streams: .pyc images, and marshalled *module* code (TYPE_CODE|FLAG_REF with
        # zero argument counts) - e.g. the payload of a bytes object freed into the glibc
        # heap, whose tcache link/key overwrote ob_refcnt and ob_type.
        raw_patterns = [(p, 0, "raw-marshal") for p in MODULE_CODE_PREFIXES]
        if self.magic is not None:
            raw_patterns.insert(0, (marshal_fmt.pyc_header(self.magic), 16, "pyc-image"))
        for pat, skip, source in raw_patterns:
            for lo, hi in self.ranges:
                for at in self.mem.reader.find_all(pat, lo, hi):
                    start = at + skip
                    if start in hits:
                        continue
                    hit = self._try_growing(start, hi, source, ver)
                    if hit:
                        hits[start] = hit
        # nested code inside an already decoded stream is part of that hit, not a new one
        out: List[MarshalHit] = []
        for h in sorted(hits.values(), key=lambda h: (h.address, -h.length)):
            if out and h.address < out[-1].address + out[-1].length:
                continue
            out.append(h)
        return out

    def _try_growing(self, start: int, hi: int, source: str, ver) -> Optional[MarshalHit]:
        """Parse a raw stream, reading more only while the parser runs out of data."""
        size = 0x1000
        while True:
            data = self._read_upto(start, hi, size)
            if not data or not marshal_fmt.looks_like_marshal_code(data[:64].ljust(64, bytes(1))):
                return None
            try:
                obj, used = marshal_fmt.loads(data, ver)
            except marshal_fmt.MarshalError as e:
                if str(e) == "truncated" and len(data) == size and size < (1 << 22):
                    size *= 4
                    continue
                return None
            except (RecursionError, ValueError, OverflowError):
                return None
            if not isinstance(obj, marshal_fmt.Code):
                return None
            return MarshalHit(start, source, "raw", obj, used, data[:used])

    def _read_upto(self, addr: int, hi: int, cap: int = 1 << 20) -> Optional[bytes]:
        out = bytearray()
        while addr < hi and len(out) < cap:
            step = min(0x1000 - (addr & 0xFFF), hi - addr)
            chunk = self.mem.read(addr, step)
            if chunk is None:
                break
            out += chunk
            addr += step
        return bytes(out) or None

    @staticmethod
    def _try(data: Optional[bytes], at: int, source: str, state: str, ver) -> Optional[MarshalHit]:
        if not data or not marshal_fmt.looks_like_marshal_code(data[:64].ljust(64, b"\0")):
            return None
        try:
            obj, used = marshal_fmt.loads(data, ver)
        except (marshal_fmt.MarshalError, RecursionError, ValueError, OverflowError):
            return None
        if not isinstance(obj, marshal_fmt.Code):
            return None
        return MarshalHit(at, source, state, obj, used, data[:used])


LOST = "<pyf-lost>"
MAX_LOCALSPLUS = 1 << 12  # a larger inline slot count is not a code object's
CO_FAST_LOCAL = 0x20  # Include/internal/pycore_code.h, 3.11+
BYTECODE_LOST = "bytecode lost"
_FIELD_DEFAULT = {"consts": (), "names": (), "localsplusnames": (), "varnames": (), "freevars": (), "cellvars": (),
                  "linetable": b"", "lnotab": b"", "localspluskinds": b"", "exceptiontable": b""}


_WANT = {
    "code": bytes, "consts": tuple, "names": tuple, "filename": str, "name": str, "linetable": bytes,
    "localsplusnames": tuple, "localspluskinds": bytes, "exceptiontable": bytes,
    "varnames": tuple, "freevars": tuple, "cellvars": tuple,
}


def _check_types(c: marshal_fmt.Code, empty_code_ok: bool = False) -> None:
    """Reject rebuilt code whose fields have the wrong types (freed / reused memory)."""
    for f, t in _WANT.items():
        if not isinstance(getattr(c, f), t):
            raise marshal_fmt.MarshalError(f"co_{f} is {type(getattr(c, f)).__name__}, expected {t.__name__}")
    if c.qualname is not None and not isinstance(c.qualname, str):
        raise marshal_fmt.MarshalError("co_qualname is not str")
    if not all(isinstance(n, str) for n in c.names + c.localsplusnames):
        raise marshal_fmt.MarshalError("non-str name")
    # mirror _PyCode_Validate so an inconsistent (freed / partly reused) object is
    # rejected here instead of producing a .pyc the target interpreter refuses
    if (not c.code and not empty_code_ok) or len(c.code) % 2:  # empty: partial rebuild, bytecode lost
        raise marshal_fmt.MarshalError("empty or odd-length bytecode")
    nargs = c.argcount + c.kwonlyargcount + bool(c.flags & 0x04) + bool(c.flags & 0x08)
    if c.localspluskinds or c.qualname is not None:  # 3.11+
        if len(c.localsplusnames) != len(c.localspluskinds):
            raise marshal_fmt.MarshalError("localsplusnames/kinds length mismatch")
        nlocals = sum(1 for k in c.localspluskinds if k & CO_FAST_LOCAL)
    else:
        nlocals = len(c.varnames)
    if c.posonlyargcount > c.argcount or nargs > nlocals:
        raise marshal_fmt.MarshalError("argument counts exceed locals")


def caches_fit(code: bytes, caches: Dict[int, int]) -> bool:
    """Every instruction's inline cache entries (3.11+) end inside the bytecode. CPython does
    not check this when it loads a code object: it writes the cache counters past the end
    (segfault in marshal.loads). Freed code whose bytecode was overwritten can fail it."""
    i, n = 0, len(code) // 2
    while i < n:
        k = caches.get(code[2 * i], 0)
        if i + k >= n and k:
            return False
        i += 1 + k
    return True


_OPCODES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "opcodes.json")


@lru_cache(maxsize=None)
def _opcode_tables() -> Dict[str, dict]:
    """Generated by tools/gen_opcodes.py from each CPython's own ``opcode`` module."""
    try:
        with open(_OPCODES, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def opcode_table(ver) -> Optional[dict]:
    return _opcode_tables().get(f"{ver.major}.{ver.minor}") if ver is not None else None


def operand_extent(code: bytes, table: Optional[dict], caches: Dict[int, int]) -> Optional[Tuple[int, int]]:
    """(co_consts entries, co_names entries) that de-specialised bytecode refers to: one
    more than the largest index its LOAD_CONST / name instructions use."""
    if not table or not code:
        return None
    ext_op, hasconst, hasname = table["extended_arg"], set(table["hasconst"]), set(table["hasname"])
    shift = {int(k): v for k, v in table.get("name_shift", {}).items()}
    nconst = nname = 0
    i, n, ext = 0, len(code) // 2, 0
    while i < n:
        op, arg = code[2 * i], code[2 * i + 1] | ext
        if op == ext_op:
            ext, i = arg << 8, i + 1
            continue
        ext = 0
        if op in hasconst:
            nconst = max(nconst, arg + 1)
        elif op in hasname:
            nname = max(nname, (arg >> shift.get(op, 0)) + 1)
        i += 1 + caches.get(op, 0)
    return nconst, nname


def deopt(raw: bytes, deopt_map: Dict[int, int], caches: Dict[int, int]) -> bytes:
    """Undo 3.11+ specialisation: base opcode for every instruction, inline caches zeroed."""
    out = bytearray(raw)
    i, n = 0, len(out) // 2
    while i < n:
        op = deopt_map.get(out[2 * i], out[2 * i])
        out[2 * i] = op
        k = caches.get(op, 0)
        for j in range(1, k + 1):
            if i + j < n:
                out[2 * (i + j)] = 0
                out[2 * (i + j) + 1] = 0
        i += 1 + k
    return bytes(out)


def library_prefixes(rt: RuntimeInfo) -> List[str]:
    """``<prefix>/lib/pythonX.Y/`` of the interpreter image: marshal streams of modules
    imported from there are ordinary import residue (the .pyc read buffer)."""
    import posixpath

    if not rt.image or rt.version is None:
        return []
    if rt.platform == "windows":  # <prefix>\pythonXY.dll -> <prefix>\Lib\
        return [paths.dirname(rt.image) + "\\Lib\\"]
    prefix = posixpath.dirname(posixpath.dirname(rt.image))
    lib = f"{prefix}/lib/python{rt.version.major}.{rt.version.minor}/"
    return [lib, f"/usr/local/lib/python{rt.version.major}.{rt.version.minor}/"]


def is_import_residue(h: MarshalHit, prefixes: Sequence[str],
                      tier: Optional[Callable[[Optional[str]], Optional[str]]] = None) -> bool:
    """A .pyc-shaped stream of a library module (an import's read buffer), not a payload.
    ``tier`` (``LibPaths.tier``) also covers bundled runtimes, whose stdlib code carries
    relative file names."""
    if h.source in ("bytes-object", "bytearray-object"):
        return False
    return paths.under(h.code.filename, prefixes) or bool(tier and tier(h.code.filename))


def tag_marshal_origin(codes: List[CodeInfo], hits: List[MarshalHit]) -> None:
    """Tag live code objects that match code found inside a marshal blob in the same
    process (same filename, name and first line): code that was loaded via marshal."""
    sig = {(c.filename, c.name, c.firstlineno) for h in hits for c in h.code.walk()}
    for c in codes:
        if (c.filename, c.name, c.firstlineno) in sig and "marshal-origin" not in c.tags:
            c.tags.append("marshal-origin")


def summarize_code(c: marshal_fmt.Code, max_names: int = 12) -> str:
    """One-line description of a (marshalled) code object for reports."""
    nested = sum(1 for _ in c.walk()) - 1
    names: List[str] = []
    for x in c.walk():
        for nm in x.names:
            if nm not in names:
                names.append(nm)
    strs = [s for x in c.walk() for s in x.consts if isinstance(s, str) and len(s) > 3][:4]
    return (f"name={c.name!r} file={c.filename!r} nested={nested} "
            f"names={names[:max_names]}{'…' if len(names) > max_names else ''} strs={strs}")
