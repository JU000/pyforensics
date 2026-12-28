"""Python call stacks and local variables per thread (3.8-3.15).

The innermost frame of each thread comes from ``python.runtime`` (3.13+
``tstate->current_frame``, 3.11/3.12 ``tstate->cframe->current_frame``, <=3.10
``tstate->frame``); frames are then followed through ``previous``:

* <=3.10 ``PyFrameObject``: code ``f_code``, position ``f_lasti`` (bytes up to 3.9,
  code units in 3.10: ``lasti_unit``), locals in ``f_localsplus`` named by
  ``co_varnames + co_cellvars + co_freevars``.
* 3.11+ ``_PyInterpreterFrame``: code ``f_code``/``f_executable`` (3.14: a tagged
  ``_PyStackRef``), position ``prev_instr`` (3.11/3.12, last executed) or
  ``instr_ptr`` (3.13+) relative to ``co_code_adaptive``, locals in ``localsplus``
  named by ``co_localsplusnames`` with ``co_localspluskinds`` (local / cell / free).
  Shim frames owned by the C stack or the interpreter (3.12+) are skipped.

Suspended generators, coroutines and async generators (``suspended``) are found on
the interpreter's GC lists. 3.11+ embeds their ``_PyInterpreterFrame`` in the object
(``gi_iframe``) with a ``gi_frame_state`` whose constants changed in 3.13 (taken
from the table); <=3.10 points to a ``PyFrameObject`` (``gi_frame``, NULL once
finished). In an asyncio program these frames hold the application's logic,
while the thread stacks show only the event loop.

Line numbers come from the version's line table (``lines.py``).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterator, List, Optional, Tuple

from . import heapwalk, lines
from .memory import Mem, is_canonical_user_ptr
from .runtime import InterpreterInfo, RuntimeInfo, ThreadInfo
from .values import ValueReader

MAX_FRAMES = 4096
MAX_LOCALS = 512


@dataclass
class Local:
    name: str
    kind: str  # local | cell | free
    value: int


@dataclass
class Frame:
    address: int
    code: int
    function: str
    filename: str
    line: Optional[int]
    owner: Optional[str] = None
    locals: List[Local] = field(default_factory=list)
    kind: str = "thread"  # thread | generator | coroutine | async_generator
    state: str = ""
    object: int = 0  # the generator/coroutine object, for suspended frames


class StackWalker:
    def __init__(self, mem: Mem, rt: RuntimeInfo, values: Optional[ValueReader] = None):
        self.mem, self.rt = mem, rt
        self.v = values or ValueReader(mem, rt)
        self.o = rt.offsets
        f = self.v.f
        self.prev, self.exe = f("interpreter_frame", "previous"), f("interpreter_frame", "executable")
        self.localsplus = f("interpreter_frame", "localsplus")
        self.owner = f("interpreter_frame", "owner")
        self.instr_ptr, self.prev_instr = f("interpreter_frame", "instr_ptr"), f("interpreter_frame", "prev_instr")
        self.lasti, self.lasti_unit = f("interpreter_frame", "lasti"), f("interpreter_frame", "lasti_unit")
        self.unit = f("interpreter_frame", "codeunit_size")
        self.skip_owners = {x for x in (f("interpreter_frame", "owned_by_cstack"),
                                        f("interpreter_frame", "owned_by_interpreter")) if x is not None}
        self.t_code = next((a for a, n in self.v.types.by_addr.items() if n == "code"), None)
        self.ok = None not in (self.prev, self.exe, self.localsplus) and self.t_code is not None

    def c(self, name: str) -> Optional[int]:
        return self.v.f("code_object", name)

    # ------------------------------------------------------------------ code --
    def _code_bytes(self, code: int, fname: str) -> Optional[bytes]:
        off = self.c(fname)
        b = self.mem.ptr(code + off) if off is not None else None
        if not is_canonical_user_ptr(b) or self.v.type_name(b) != "bytes":
            return None
        n = self.mem.i64(b + self.v.f("bytes_object", "ob_size"))
        if n is None or not 0 <= n <= 1 << 22:
            return None
        return self.mem.read(b + self.v.f("bytes_object", "ob_sval"), n) if n else b""

    def line_of(self, code: int, position: Optional[int]) -> Optional[int]:
        """``position``: byte offset (<=3.10) or code-unit index (3.11+)."""
        first = self.mem.i32(code + self.c("firstlineno"))
        if first is None or position is None or position < 0:
            return first
        if self.c("co_code_adaptive") is not None:  # 3.11+ location table
            t = self._code_bytes(code, "linetable")
            return lines.line_locations_311(t, first, position) if t is not None else None
        if self.c("lnotab") is not None:
            t = self._code_bytes(code, "lnotab")
            return lines.line_lnotab(t, first, position) if t is not None else None
        t = self._code_bytes(code, "linetable")
        return lines.line_linetable_310(t, first, position) if t is not None else None

    def local_names(self, code: int) -> List[Tuple[str, str]]:
        """``(name, kind)`` in slot order."""
        if self.c("localsplusnames") is not None:  # 3.11+
            names = self.v.tuple_items(self.mem.ptr(code + self.c("localsplusnames")), MAX_LOCALS)
            kinds = self._code_bytes(code, "localspluskinds") or b""
            fc, ff = self.c("fast_cell"), self.c("fast_free")
            out = []
            for i, n in enumerate(names):
                k = kinds[i] if i < len(kinds) else 0
                kind = "free" if ff and k & ff else "cell" if fc and k & fc else "local"
                out.append((self.v.str_(n, 128) or f"#{i}", kind))
            return out
        out = []
        for fname, kind in (("varnames", "local"), ("cellvars", "cell"), ("freevars", "free")):
            off = self.c(fname)
            tup = self.mem.ptr(code + off) if off is not None else None
            for n in self.v.tuple_items(tup, MAX_LOCALS) if is_canonical_user_ptr(tup) else []:
                out.append((self.v.str_(n, 128) or "?", kind))
        return out

    # ---------------------------------------------------------------- frames --
    def _position(self, frame: int, code: int) -> Optional[int]:
        if self.lasti is not None:  # <=3.10
            lasti = self.mem.i32(frame + self.lasti)
            return None if lasti is None else lasti * (self.lasti_unit or 1)
        ptr_off = self.instr_ptr if self.instr_ptr is not None else self.prev_instr
        if ptr_off is None or self.unit is None:
            return None
        ip = self.mem.ptr(frame + ptr_off)
        base = code + self.c("co_code_adaptive")
        if ip is None or ip < base:
            return None
        return (ip - base) // self.unit

    def frame_at(self, frame: int, with_locals: bool = False) -> Optional[Frame]:
        owner = None
        if self.owner is not None:
            owner = self.mem.u8(frame + self.owner)
            if owner in self.skip_owners:
                return Frame(frame, 0, "", "", None, owner="shim")
        code = self.v.untag(self.mem.ptr(frame + self.exe))
        if not is_canonical_user_ptr(code) or self.v.type_of(code) != self.t_code:
            return None
        qn = self.c("qualname")
        name = self.v.str_(self.mem.ptr(code + (qn if qn is not None else self.c("name"))), 256) or "?"
        fn = self.v.str_(self.mem.ptr(code + self.c("filename")), 1024) or "?"
        fr = Frame(frame, code, name, fn, self.line_of(code, self._position(frame, code)))
        if with_locals:
            names = self.local_names(code)
            raw = self.mem.read(frame + self.localsplus, 8 * len(names)) if names else b""
            for i, (n, kind) in enumerate(names):
                if raw is None:
                    break
                val = int.from_bytes(raw[8 * i : 8 * i + 8], "little")
                fr.locals.append(Local(n, kind, self.v.untag(val)))
        return fr

    GEN_KINDS = ("generator", "coroutine", "async_generator")

    def _gen_state(self, gen: int) -> Optional[str]:
        g = self.v.f
        off = g("gen_object", "frame_state")
        if off is None:  # <=3.10: a live generator still owns its frame object
            return "suspended" if self.mem.ptr(gen + g("gen_object", "frame")) else None
        raw = self.mem.read(gen + off, 1)
        if raw is None:
            return None
        st = raw[0] - 256 if raw[0] >= 128 else raw[0]
        names = {g("gen_object", n): n[6:] for n in (
            "state_created", "state_suspended", "state_suspended_yield_from",
            "state_suspended_yield_from_locked", "state_executing",
            "state_completed", "state_cleared") if g("gen_object", n) is not None}
        return names.get(st, f"state{st}")

    def suspended(self, interp: InterpreterInfo, with_locals: bool = False,
                  include_created: bool = False) -> Iterator[Frame]:
        """Frames of generators/coroutines that are not running on a thread."""
        if not self.ok:
            return
        kinds = {a: n for a, n in self.v.types.by_addr.items() if n in self.GEN_KINDS}
        if not kinds:
            return
        wanted = {"suspended", "suspended_yield_from", "suspended_yield_from_locked"} | (
            {"created"} if include_created else set())
        for obj in heapwalk.gc_objects(self.mem, self.rt, interp):
            kind = kinds.get(self.v.type_of(obj.address))
            if kind is None:
                continue
            gen = obj.address
            state = self._gen_state(gen)
            if state not in wanted:
                continue
            iframe = self.v.f("gen_object", "iframe")
            frame = gen + iframe if iframe is not None else self.mem.ptr(gen + self.v.f("gen_object", "frame"))
            if not is_canonical_user_ptr(frame):
                continue
            fr = self.frame_at(frame, with_locals)
            if fr is None or fr.owner == "shim":
                continue
            fr.kind, fr.state, fr.object = kind, state, gen
            yield fr

    def frames(self, thread: ThreadInfo, with_locals: bool = False) -> Iterator[Frame]:
        if not self.ok:
            return
        cur, seen = thread.current_frame, set()
        while is_canonical_user_ptr(cur) and cur not in seen and len(seen) < MAX_FRAMES:
            seen.add(cur)
            fr = self.frame_at(cur, with_locals)
            if fr is not None and fr.owner != "shim":
                yield fr
            cur = self.mem.ptr(cur + self.prev)
