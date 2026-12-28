"""Bytecode offset -> source line, for the three CPython line-table formats.

* 3.8/3.9 ``co_lnotab``: (byte increment, signed line increment) pairs
  (``Objects/lnotab_notes.txt``).
* 3.10 ``co_linetable``: (byte-range length, signed line delta) pairs; a delta of
  -128 means "no line" for that range (PEP 626).
* 3.11+ ``co_linetable`` location table (PEP 657, ``Objects/locations.md``): entries
  of ``1 | code(4) | length-1(3)`` followed by varints; the length counts code units.

The formats are part of the code object's on-disk/marshal contract per version, so
they are selected by the table field the version has (``lnotab`` / ``linetable``
plus the presence of ``co_code_adaptive``), not by version number.
"""

from __future__ import annotations

from typing import FrozenSet, Iterator, Optional, Tuple

NO_LINE_310 = -128


def _signed(b: int) -> int:
    return b - 256 if b >= 128 else b


def line_lnotab(lnotab: bytes, firstlineno: int, byte_offset: int) -> int:
    line, addr = firstlineno, 0
    for i in range(0, len(lnotab) - 1, 2):
        addr += lnotab[i]
        if addr > byte_offset:
            break
        line += _signed(lnotab[i + 1])
    return line


def line_linetable_310(table: bytes, firstlineno: int, byte_offset: int) -> Optional[int]:
    line, start = firstlineno, 0
    for i in range(0, len(table) - 1, 2):
        sdelta, ldelta = table[i], _signed(table[i + 1])
        end = start + sdelta
        if ldelta != NO_LINE_310:
            line += ldelta
        if start <= byte_offset < end:
            return None if ldelta == NO_LINE_310 else line
        start = end
    return None


def _varint(t: bytes, i: int) -> Tuple[int, int]:
    val = shift = 0
    while i < len(t):
        b = t[i]
        i += 1
        if shift < 64:  # real values fit in a few bytes; a corrupt run of continuation
            val |= (b & 63) << shift  # bytes must not build a huge int
        shift += 6
        if not b & 64:
            break
    return val, i


def _svarint(t: bytes, i: int) -> Tuple[int, int]:
    v, i = _varint(t, i)
    return (-(v >> 1) if v & 1 else v >> 1), i


def locations_311(table: bytes, firstlineno: int) -> Iterator[Tuple[int, int, Optional[int]]]:
    """``(first code unit, end code unit, line or None)`` ranges of a 3.11+ table."""
    i, unit, line = 0, 0, firstlineno
    while i < len(table):
        b = table[i]
        i += 1
        if not b & 0x80:
            return  # not an entry start: corrupt / truncated
        code, length = (b >> 3) & 15, (b & 7) + 1
        cur: Optional[int]
        if code == 15:  # no location
            cur = None
        elif code == 14:  # long form
            d, i = _svarint(table, i)
            line += d
            _, i = _varint(table, i)  # end line delta
            _, i = _varint(table, i)  # column + 1
            _, i = _varint(table, i)  # end column + 1
            cur = line
        elif code == 13:  # no column
            d, i = _svarint(table, i)
            line += d
            cur = line
        elif code >= 10:  # one-line forms: line delta = code - 10, two column bytes
            line += code - 10
            i += 2
            cur = line
        else:  # short form: same line, one column byte
            i += 1
            cur = line
        yield unit, unit + length, cur
        unit += length


def line_locations_311(table: bytes, firstlineno: int, unit_index: int) -> Optional[int]:
    for start, end, line in locations_311(table, firstlineno):
        if start <= unit_index < end:
            return line
    return None


def line_set(fmt: str, table: bytes, firstlineno: int) -> FrozenSet[int]:
    """Source lines named by a code object's table. ``fmt``: ``lnotab`` (3.8/3.9),
    ``linetable310`` (3.10) or ``locations`` (3.11+)."""
    lines = [firstlineno]
    if fmt == "lnotab":
        line = firstlineno
        for i in range(0, len(table) - 1, 2):
            line += _signed(table[i + 1])
            lines.append(line)
    elif fmt == "linetable310":
        line = firstlineno
        for i in range(0, len(table) - 1, 2):
            d = _signed(table[i + 1])
            if d != NO_LINE_310:
                line += d
                lines.append(line)
    else:
        lines += [ln for _a, _b, ln in locations_311(table, firstlineno) if ln is not None]
    return frozenset(ln for ln in lines if ln > 0) or frozenset((firstlineno,))


def line_span(fmt: str, table: bytes, firstlineno: int) -> Tuple[int, int]:
    """(lowest, highest) source line covered by a code object's table."""
    lines = line_set(fmt, table, firstlineno)
    return min(lines), max(lines)
