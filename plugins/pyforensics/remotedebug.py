"""PEP 768 (``sys.remote_exec``, CPython 3.14+) residue analysis.

Mechanics (Python/ceval_gil.c, 3.14):
  * the debugger writes the script path into
    ``PyThreadState.remote_debugger_support.debugger_script_path[512]`` and sets
    ``debugger_pending_call = 1`` (+ the eval breaker bit);
  * ``_PyRunRemoteDebugger`` clears only ``debugger_pending_call``; the 512-byte
    path buffer is never wiped;
  * it copies the buffer into ``PyMem_Malloc(512)`` (pymalloc size class 31),
    runs the script, then ``PyMem_Free``s the copy: only the first 8 bytes are
    overwritten by the free-list link, the rest of the path survives.

Evidence produced here:
  ``tstate.script_path``  path still in a thread state (pending=1: not yet run)
  ``freed-copy``          a freed 512-byte pymalloc block shaped like the copy
                          (8-byte link, path text, NUL, zero fill to 512)
  ``needle``              analyst-supplied strings (ground truth / IOCs)
"""

from __future__ import annotations

import ast
import warnings
from dataclasses import dataclass
from typing import Iterable, Iterator, List, Optional, Sequence, Tuple

from . import pymalloc
from .memory import Mem
from .runtime import RuntimeInfo

PATH_BUF = 512
CLOBBERED = 8  # bytes overwritten by pymalloc's free-list link


@dataclass
class Finding:
    kind: str
    address: int
    tid: Optional[int]
    state: str
    value: str
    detail: str = ""


def _printable_path(s: bytes) -> bool:
    if not s:
        return False
    if any(c < 0x20 or c == 0x7F for c in s):
        return False
    try:
        s.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def path_copy_remnant(block: bytes) -> Optional[bytes]:
    """Return ``path[8:]`` if ``block`` looks like a freed copy of the path buffer."""
    if len(block) < PATH_BUF:
        return None
    body = block[CLOBBERED:PATH_BUF]
    nul = body.find(b"\x00")
    if nul < 1:
        return None
    text = body[:nul]
    if not _printable_path(text):
        return None
    if body[nul:].strip(b"\x00"):
        return None  # the copy is zero-filled after the path (whole 512-byte buffer copied)
    if b"/" not in text and b"\\" not in text and b"." not in text:
        return None
    return text


def thread_findings(rt: RuntimeInfo) -> Iterator[Finding]:
    for interp in rt.interpreters:
        for th in interp.threads:
            if th.debugger_script_path is None:
                continue
            path = th.debugger_script_path
            if not path and not th.debugger_pending_call:
                continue
            state = "pending" if th.debugger_pending_call else "executed-or-cleared"
            yield Finding(
                kind="tstate.script_path",
                address=th.address,
                tid=th.native_thread_id,
                state=state,
                value=path.decode("utf-8", "replace"),
                detail=f"remote_debug={interp.remote_debugging_enabled}",
            )


def freed_copy_findings(
    mem: Mem, ranges: Sequence[Tuple[int, int]], rt: RuntimeInfo, known_paths: Iterable[bytes] = ()
) -> Iterator[Finding]:
    lay = pymalloc.layout_for(rt)
    if lay is None:
        return
    path_size_class = PATH_BUF // lay.alignment - 1  # the 512-byte class
    known = [p for p in known_paths if len(p) > CLOBBERED]
    for pool in pymalloc.iter_pools(mem, ranges, lay):
        if pool.szidx != path_size_class:
            continue
        for addr, state in pymalloc.iter_blocks(mem, pool, states=("free", "virgin")):
            block = mem.read(addr, PATH_BUF)
            if block is None:
                continue
            tail = path_copy_remnant(block)
            if tail is None:
                continue
            full = next((p for p in known if p[CLOBBERED:] == tail), None)
            if full is not None:
                value, detail = full.decode("utf-8", "replace"), "prefix restored from tstate buffer"
            else:
                value, detail = "?" * CLOBBERED + tail.decode("utf-8", "replace"), "first 8 bytes overwritten by free-list link"
            yield Finding("freed-copy", addr, None, f"{state} (pool {pool.address:#x})", value, detail)


def _looks_like_source(text: bytes) -> bool:
    if len(text) < 16 or b"\n" not in text:
        return False
    printable = sum(1 for c in text if c in (9, 10, 13) or 0x20 <= c < 0x7F or c >= 0x80)
    if printable < 0.97 * len(text):
        return False
    try:
        with warnings.catch_warnings():  # e.g. SyntaxWarning for "\p" in recovered text
            warnings.simplefilter("ignore")
            tree = ast.parse(text, "<freed>")  # parse only, never compiled or executed
    except (SyntaxError, ValueError):
        return False
    # A JSON record or other bare literal also parses as Python; it is data, not a script.
    return not all(isinstance(node, _DATA_NODES) or (isinstance(node, ast.Name) and node.id in _JSON_NAMES)
                   for node in ast.walk(tree))


_DATA_NODES = (ast.Module, ast.Expr, ast.Constant, ast.Dict, ast.List, ast.Tuple, ast.Set,
               ast.Load, ast.UnaryOp, ast.USub, ast.UAdd)
_JSON_NAMES = {"true", "false", "null"}


def freed_source_findings(
    mem: Mem, ranges: Sequence[Tuple[int, int]], rt: RuntimeInfo
) -> Iterator[Tuple[Finding, bytes]]:
    """Freed ``bytes`` objects whose payload parses as Python source.

    ``run_remote_debugger_script`` reads the whole script into a bytes object and
    frees it after running; for scripts up to ~470 bytes that object lives in a
    pymalloc block where only ``ob_refcnt`` gets clobbered, so ``ob_type``,
    ``ob_size`` and the source text survive.
    """
    if rt.offsets is None:
        return
    bytes_type = rt.resolve_symbol(mem, "PyBytes_Type")
    if bytes_type is None:
        return
    ob_type = rt.offsets.get("pyobject", "ob_type")
    ob_size = rt.offsets.get("bytes_object", "ob_size")
    ob_sval = rt.offsets.get("bytes_object", "ob_sval")
    if None in (ob_type, ob_size, ob_sval):
        return
    lay = pymalloc.layout_for(rt)
    if lay is None:
        return
    pool_size = lay.pool_size
    needle = bytes_type.to_bytes(8, "little")
    for pool in pymalloc.iter_pools(mem, ranges, lay):
        raw = mem.read_padded(pool.address, pool_size)
        if raw is None or needle not in raw:
            continue
        free = pymalloc.free_list(mem, pool)
        virgin_from = pool.address + pool.nextoffset
        bs = pool.block_size
        for i in range(pool.nblocks):
            off = lay.overhead + i * bs
            addr = pool.address + off
            if addr in free:
                state = "free"
            elif addr >= virgin_from:
                state = "virgin"
            else:
                continue
            blk = raw[off : off + bs]
            if blk[ob_type : ob_type + 8] != needle:
                continue
            n = int.from_bytes(blk[ob_size : ob_size + 8], "little")
            if not 16 <= n <= bs - ob_sval - 1:
                continue
            text = blk[ob_sval : ob_sval + n]
            if not _looks_like_source(text):
                continue
            first = text.decode("utf-8", "replace").strip().splitlines()
            summary = " | ".join(first[:3])[:160]
            yield Finding("freed-source", addr, None, f"{state} (size class {bs})", summary,
                          f"{n} bytes, ob_type=PyBytes_Type"), text


def needle_findings(
    mem: Mem, ranges: Sequence[Tuple[int, int]], needles: Sequence[bytes], lay: Optional[pymalloc.PoolLayout]
) -> Iterator[Finding]:
    """Report every hit of each needle with its pymalloc block state when inside a pool."""
    for needle in needles:
        for start, end in ranges:
            for hit in mem.reader.find_all(needle, start, end):
                state, detail = "outside-pymalloc", ""
                pool = None
                if lay is not None:
                    base = hit & ~(lay.pool_size - 1)
                    raw = mem.read(base, lay.overhead)
                    pool = pymalloc.parse_pool_header(raw, base, lay) if raw else None
                if pool is not None and hit >= pool.first_block:
                    idx = (hit - pool.first_block) // pool.block_size
                    block = pool.first_block + idx * pool.block_size
                    if block >= pool.address + pool.nextoffset:
                        state = "virgin"
                    elif block in pymalloc.free_list(mem, pool):
                        state = "free"
                    else:
                        state = "used"
                    detail = f"block {block:#x}+{hit - block} size {pool.block_size}"
                yield Finding("needle", hit, None, state, needle.decode("utf-8", "replace"), detail)


def analyse(
    mem: Mem,
    rt: RuntimeInfo,
    anon_ranges: Sequence[Tuple[int, int]],
    scan_freed: bool = True,
    needles: Sequence[bytes] = (),
    sources: Optional[bool] = None,
    recovered: Optional[list] = None,
) -> List[Finding]:
    """``sources``: None = scan freed bytes for source only if injection residue was found."""
    out = list(thread_findings(rt))
    known = [f.value.encode() for f in out if f.value]
    if scan_freed:
        out.extend(freed_copy_findings(mem, anon_ranges, rt, known))
        if sources or (sources is None and any(f.value for f in out)):
            for finding, text in freed_source_findings(mem, anon_ranges, rt):
                out.append(finding)
                if recovered is not None:
                    recovered.append((finding, text))
    if needles:
        out.extend(needle_findings(mem, anon_ranges, needles, pymalloc.layout_for(rt)))
    return out
