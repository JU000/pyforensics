"""Line-table decoders (lines.py) against hand-built tables and, for the 3.11+
location table, against the host interpreter's own ``co_positions``."""

import sys
import textwrap

import pytest

from pyforensics import lines


def test_lnotab_38():
    # firstlineno 10; bytes 0-5 -> 10, 6-13 -> 12, 14.. -> 11 (negative delta)
    tab = bytes([6, 2, 8, 0xFF])
    assert lines.line_lnotab(tab, 10, 0) == 10
    assert lines.line_lnotab(tab, 10, 5) == 10
    assert lines.line_lnotab(tab, 10, 6) == 12
    assert lines.line_lnotab(tab, 10, 13) == 12
    assert lines.line_lnotab(tab, 10, 14) == 11
    assert lines.line_lnotab(tab, 10, 100) == 11


def test_lnotab_large_jump_split():
    # a line jump > 127 is split into (0, 127), (n, rest) pairs
    tab = bytes([0, 127, 4, 73])
    assert lines.line_lnotab(tab, 1, 0) == 128
    assert lines.line_lnotab(tab, 1, 4) == 201


def test_linetable_310():
    # (range length, line delta): [0,4) line 5, [4,10) no line, [10,16) line 7
    tab = bytes([4, 0, 6, 0x80, 6, 2])
    assert lines.line_linetable_310(tab, 5, 0) == 5
    assert lines.line_linetable_310(tab, 5, 3) == 5
    assert lines.line_linetable_310(tab, 5, 4) is None
    assert lines.line_linetable_310(tab, 5, 10) == 7
    assert lines.line_linetable_310(tab, 5, 16) is None


def test_varints():
    assert lines._varint(bytes([5]), 0) == (5, 1)
    assert lines._varint(bytes([64 | 1, 2]), 0) == (1 | (2 << 6), 2)
    assert lines._svarint(bytes([7]), 0) == (-3, 1)
    assert lines._svarint(bytes([6]), 0) == (3, 1)


def test_locations_311_handmade():
    tab = bytes([
        0x80 | (13 << 3) | 1, 4,      # no-column, line +2, 2 units
        0x80 | (11 << 3) | 0, 1, 5,   # one-line form, +1, 1 unit
        0x80 | (15 << 3) | 2,         # no location, 3 units
        0x80 | (0 << 3) | 0, 3,       # short form, same line, 1 unit
    ])
    got = list(lines.locations_311(tab, 10))
    assert got == [(0, 2, 12), (2, 3, 13), (3, 6, None), (6, 7, 13)]
    assert lines.line_locations_311(tab, 10, 1) == 12
    assert lines.line_locations_311(tab, 10, 4) is None
    assert lines.line_locations_311(tab, 10, 99) is None


@pytest.mark.skipif(sys.version_info < (3, 11), reason="needs a 3.11+ host for co_positions")
def test_locations_311_matches_host():
    src = textwrap.dedent('''
        def f(a, b):
            x = a + b
            if x > 3:
                y = [i * 2
                     for i in range(x)]
            else:
                y = None

            try:
                z = {"k": y,
                     "v": (a,
                           b)}
            except Exception as e:
                z = str(e)
            return z
    ''')
    ns = {}
    exec(compile(src, "<t>", "exec"), ns)
    codes = [ns["f"].__code__] + [c for c in ns["f"].__code__.co_consts if hasattr(c, "co_code")]
    checked = 0
    for co in codes:
        positions = list(co.co_positions())
        for unit, pos in enumerate(positions):
            want = pos[0]
            assert lines.line_locations_311(co.co_linetable, co.co_firstlineno, unit) == want, (co, unit)
            checked += 1
    assert checked > 20


def test_line_span_lnotab_and_310():
    # lnotab: line 10, +2 lines, -1 line, +5 lines -> span 10..16
    assert lines.line_span("lnotab", bytes([2, 2, 4, 255, 6, 5]), 10) == (10, 16)
    # 3.10: ranges of 2 bytes; a -128 delta is "no line" and does not move the line
    assert lines.line_span("linetable310", bytes([2, 0, 2, 3, 2, 128, 2, 1]), 20) == (20, 24)


@pytest.mark.skipif(sys.version_info < (3, 11), reason="host needs PEP 657 location tables")
def test_line_span_matches_host_positions():
    src = textwrap.dedent('''
        def f(a):
            x = a + 1

            def inner():
                return x
            return (inner,
                    x)
    ''')
    ns = {}
    exec(compile(src, "<t>", "exec"), ns)
    for co in (ns["f"].__code__, *[c for c in ns["f"].__code__.co_consts if hasattr(c, "co_code")]):
        want = [p[0] for p in co.co_positions() if p[0]] + [co.co_firstlineno]
        assert lines.line_span("locations", co.co_linetable, co.co_firstlineno) == (min(want), max(want))
