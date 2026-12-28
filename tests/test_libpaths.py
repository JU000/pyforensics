"""libpaths: stdlib / installed-package tiers (venv site-packages comes from sys.path, not the image)."""

from pyforensics import offset_tables, runtime
from pyforensics.code import CYTHON_FILES, CodeAnalyzer, CodeInfo
from pyforensics.libpaths import LibPaths, lib_paths
from pyforensics.memory import BytesReader, Mem
from pyforensics.version import PyVersion


def test_tier_without_sysdict():
    ver = PyVersion(3, 12, 3)
    offs, _ = offset_tables.lookup(ver)
    rt = runtime.RuntimeInfo(address=None, version=ver, free_threaded=False, method="t", offsets=offs,
                             image="/usr/bin/python3.12")
    lp = lib_paths(Mem(BytesReader({})), rt)
    assert lp.tier("/usr/lib/python3.12/json/__init__.py") == "stdlib"
    assert lp.tier("<frozen importlib._bootstrap>") == "stdlib"
    assert lp.tier("/usr/lib/python3/dist-packages/apt/__init__.py") == "site"
    assert lp.tier("/usr/local/lib/python3.12/dist-packages/x.py") == "site"
    # a venv is unknown until sys.prefix / sys.path are read from memory
    assert lp.tier("/home/u/venv/lib/python3.12/site-packages/flask/app.py") is None
    assert lp.tier("/tmp/x.py") is None and lp.tier("<string>") is None


def test_tier_site_checked_before_stdlib():
    lp = LibPaths(stdlib=("/usr/lib/python3.12/",), site=("/home/u/venv/lib/python3.12/site-packages/",))
    assert lp.tier("/home/u/venv/lib/python3.12/site-packages/attr/_make.py") == "site"
    # a site-packages directory that is not on this process's sys.path is not "installed here"
    assert lp.tier("/usr/lib/python3.12/site-packages/evil.py") is None
    assert lp.tier("/usr/lib/python3.12/os.py") == "stdlib"


def _code(addr, name, filename):
    return CodeInfo(addr, "live", name, name, filename, 1, 0, 0, 4)


def test_apply_holders():
    ver = PyVersion(3, 12, 3)
    offs, _ = offset_tables.lookup(ver)
    rt = runtime.RuntimeInfo(address=None, version=ver, free_threaded=False, method="t", offsets=offs)
    ca = CodeAnalyzer(Mem(BytesReader({})), rt, [])
    lp = LibPaths(site=("/v/lib/python3.12/site-packages/",))
    codes = [_code(0x10, "f", "src/x.pyx"), _code(0x20, "<module>", "<string>"), _code(0x30, "g", "/tmp/a.py"),
             _code(0x40, "h", "/tmp/b.py"), _code(0x50, "k", "payload.py")]
    for c in codes:
        c.tags = ca.tags(c)
    held = {0x10: ["_cython_3_1.cython_function_or_method"], 0x20: ["typing.ForwardRef"],
            0x30: ["native:/v/lib/python3.12/site-packages/m.so"], 0x40: ["native:/tmp/evil.so"],
            0x50: ["native:anonymous"]}
    ca.apply_holders(codes, held, lp.tier)
    by = {c.address: c for c in codes}
    assert by[0x10].reach == {"cyfunction"} and "unattached" not in by[0x10].tags
    assert by[0x20].reach == {"forwardref"} and by[0x20].tags == []
    assert by[0x30].reach == {"native-lib"}
    assert "unattached" in by[0x40].tags and by[0x40].holders == ["native:/tmp/evil.so"]
    assert "unattached" in by[0x50].tags  # anonymous native memory only counts for Cython file names
    assert "src/x.pyx".endswith(CYTHON_FILES)


BUNDLE_NAMES = frozenset({"encodings", "os", "base64", "urllib", "zipfile", "struct", "_socket", "importlib"})


def test_bundled_runtime_stdlib_by_name():
    """Embeddable / PyInstaller: stdlib comes from an archive and carries relative co_filename."""
    mei = "C:\\Users\\jj\\AppData\\Local\\Temp\\_MEI12\\"
    lp = LibPaths(stdlib=(mei + "base_library.zip\\",), bundle_roots=(mei,), stdlib_names=BUNDLE_NAMES)
    assert lp.tier("encodings\\cp1252.py") == "stdlib"            # relative co_filename
    assert lp.bundled_stdlib_module("encodings\\__init__.py") == "encodings"
    assert lp.tier("base64.py") == "stdlib" and lp.tier("urllib/parse.py") == "stdlib"
    assert lp.tier(mei + "os.pyc") == "stdlib"                     # PYZ module __file__
    assert lp.tier(mei + "zipfile\\_path\\glob.py") == "stdlib"
    assert lp.tier(mei + "_socket.pyd") == "stdlib"
    assert lp.tier(mei + "base_library.zip\\encodings\\aliases.pyc") == "stdlib"
    assert lp.bundled_stdlib_module(mei + "base_library.zip\\encodings\\aliases.pyc") == "encodings.aliases"
    # the application and the packer's bootstrap stay outside
    for p in ("main.py", mei + "main.py", "pyimod02_importers.py", "pyi_rth_inspect.py", "<string>",
              "..\\os.py", "C:\\Users\\jj\\os.py"):
        assert lp.tier(p) is None, p


def test_relative_names_need_a_bundled_runtime():
    # an ordinary install has absolute stdlib file names: a relative one is not stdlib there
    lp = LibPaths(stdlib=("C:\\pyf\\py313\\Lib\\",), stdlib_names=BUNDLE_NAMES)
    assert lp.tier("encodings\\cp1252.py") is None and lp.tier("base64.py") is None
    # 3.8 / 3.9 have no sys.stdlib_module_names: nothing is inferred
    lp = LibPaths(bundle_roots=("C:\\x\\",))
    assert lp.tier("base64.py") is None


def test_bundled_import_residue():
    from pyforensics import code as pycode
    from pyforensics.marshal_fmt import Code

    lp = LibPaths(bundle_roots=("C:\\cab\\",), stdlib_names=BUNDLE_NAMES)
    c = Code(name="<module>", filename="encodings\\cp1252.py", code=b"\0\0")
    hit = pycode.MarshalHit(0, "bytes-pyc", "freed", c, 1, b"")
    assert pycode.is_import_residue(hit, [], lp.tier)
    assert not pycode.is_import_residue(pycode.MarshalHit(0, "bytes-object", "live", c, 1, b""), [], lp.tier)


def test_bundled_same_file():
    from pyforensics.structural import Structural

    s = object.__new__(Structural)
    s.lp = LibPaths(bundle_roots=("C:\\cab\\",), stdlib_names=BUNDLE_NAMES)
    zip_file = "C:\\cab\\python313.zip\\encodings\\__init__.pyc"
    assert s._bundled_same_file("encodings\\__init__.py", zip_file)
    assert s._module_for_file("encodings\\__init__.py") == "encodings"
    assert not s._bundled_same_file("encodings\\__init__.py", "C:\\cab\\python313.zip\\base64.pyc")
    assert not s._bundled_same_file("main.py", "C:\\cab\\main.py")  # not a stdlib name
