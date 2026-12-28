"""marshal_fmt against the host interpreter's own marshal (host layout only;
other versions are cross-checked in the lab guest by scenarios/code_marshal_check.py)."""

import marshal
import sys

import pytest

from pyforensics import marshal_fmt

HOST = sys.version_info[:2]

SRC = '''
import os
KEY = b"\\x00fake-key"
URL = "http://c2.invalid/beacon"
def beacon(n, *a, k=1, **kw):
    big = 1 << 100
    return [x * 2.5 for x in range(n) if x in {1, 2, 3}], big, -7, 1j, ..., None, True
class C:
    def m(self):
        return beacon
'''


def test_reader_matches_host_marshal():
    code = compile(SRC, "<string>", "exec")
    obj, used = marshal_fmt.loads(marshal.dumps(code), HOST)
    assert used == len(marshal.dumps(code))
    assert isinstance(obj, marshal_fmt.Code)
    names = {c.name for c in obj.walk()}
    assert {"<module>", "beacon", "C", "m"} <= names
    assert "http://c2.invalid/beacon" in obj.consts
    assert obj.code == code.co_code


def test_writer_roundtrip_through_host_marshal():
    code = compile(SRC, "<string>", "exec")
    obj, _ = marshal_fmt.loads(marshal.dumps(code), HOST)
    again = marshal.loads(marshal_fmt.dumps(obj, HOST))
    assert again.co_code == code.co_code and again.co_consts[:3] == code.co_consts[:3]
    ns = {}
    exec(again, ns)  # benign test source
    assert ns["beacon"](4)[1] == 1 << 100


def test_garbage_rejected():
    assert not marshal_fmt.looks_like_marshal_code(b"hello world" * 5)
    with pytest.raises(marshal_fmt.MarshalError):
        marshal_fmt.loads(b"c" + b"\xff" * 40, HOST)
    with pytest.raises(marshal_fmt.MarshalError):
        marshal_fmt.loads(b"(\x05\x00\x00\x00N", HOST)


def test_frozendict_315():
    """marshal v6 (3.15): TYPE_FROZENDICT '}' is a dict body; unknown to older versions."""
    blob = b"}" + b"z\x01a" + b"i\x01\x00\x00\x00" + b"0"
    obj, end = marshal_fmt.loads(blob, (3, 15))
    assert isinstance(obj, marshal_fmt.FrozenDict) and obj == {"a": 1} and end == len(blob)
    assert repr(obj) == "frozendict({'a': 1})"
    assert marshal_fmt.dumps(obj, (3, 15)).startswith(b"}")
    assert marshal_fmt.dumps(obj, (3, 14)).startswith(b"{")
    with pytest.raises(marshal_fmt.MarshalError):
        marshal_fmt.loads(blob, (3, 14))
