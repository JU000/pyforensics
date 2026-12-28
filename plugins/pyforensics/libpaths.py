"""Where a process's library code lives (origin grading for python.code / python.hooks).

Two tiers, both derived from the process's own memory:

* **stdlib**: ``<prefix>/lib/pythonX.Y/`` (without ``site-``/``dist-packages``) for the
  interpreter image's prefix and ``sys.base_prefix`` / ``sys.base_exec_prefix``, plus
  ``/usr/lib/pythonX.Y/``, ``/usr/local/lib/pythonX.Y/`` and frozen modules.
* **site**: installed third-party packages - every ``sys.path`` entry ending in
  ``site-packages`` / ``dist-packages`` (this covers virtual environments, whose
  ``sys.prefix`` differs from the interpreter image's), and the same directories under
  ``sys.prefix`` / ``sys.exec_prefix``.

Being in *site* says "installed into this environment", not "benign": a malicious
package installed with pip lives there too. Callers keep the two tiers apart.

**Bundled runtimes** (the python.org embeddable zip, PyInstaller, cx_Freeze / py2exe)
ship the standard library as an archive on ``sys.path`` (``pythonXY.zip``,
``base_library.zip``, ``library.zip``) next to the application, and compile it with
*relative* ``co_filename`` values (``encodings\\cp1252.py``). There is no stdlib
directory to compare with, so inside such a runtime - the archive's directory, or a
relative file name - a path counts as stdlib when its top-level name is one of the
process's own ``sys.stdlib_module_names`` (3.10+). ``main.py`` or ``pyimod01_archive.py``
stay outside. This is a name test: a payload named after a stdlib module inside the
bundle passes it, which is why python.hooks / python.structural still check that a
library function lives in its module's namespace (``Structural.code_claim``).
"""

from __future__ import annotations

import posixpath
import re
import struct
from dataclasses import dataclass, field
from typing import FrozenSet, List, Optional, Tuple

from . import paths
from .heapwalk import DictReader
from .memory import Mem, is_canonical_user_ptr
from .objects import Decoder, TypeResolver
from .runtime import InterpreterInfo, RuntimeInfo
from .values import ValueReader

MAX_PATH_ENTRIES = 256
MAX_STDLIB_NAMES = 1 << 12
SITE_DIRS = ("site-packages", "dist-packages")
# stdlib archives of bundled runtimes: embeddable, PyInstaller, cx_Freeze / py2exe
BUNDLE_ARCHIVE = re.compile(r"^(python3\d+|base_library|library)\.zip$", re.IGNORECASE)
CODE_EXT = re.compile(r"\.(py|pyc|pyw|pyd|so)$", re.IGNORECASE)


@dataclass
class LibPaths:
    stdlib: Tuple[str, ...] = ()
    site: Tuple[str, ...] = ()
    sys_prefix: Optional[str] = None
    sys_path: List[str] = field(default_factory=list)
    bundle_roots: Tuple[str, ...] = ()  # directories of the stdlib archives (bundled runtimes)
    stdlib_names: FrozenSet[str] = frozenset()  # sys.stdlib_module_names

    def tier(self, path: Optional[str]) -> Optional[str]:
        """'site' / 'stdlib' / None for a file path (site is checked first: site-packages
        directories live under the stdlib directory)."""
        if not path:
            return None
        if any(s in paths.norm(path) for s in SITE_DIRS):
            return "site" if paths.under(path, self.site) else None
        if paths.under(path, self.stdlib):
            return "stdlib"
        if self.bundled_stdlib_module(path):
            return "stdlib"
        return None

    def bundle_relative(self, path: Optional[str]) -> Optional[str]:
        """``path`` relative to a bundled runtime's root, for a path inside that root or a
        relative ``co_filename``; None elsewhere (and when the runtime is not bundled)."""
        if not path or not self.bundle_roots or not self.stdlib_names or path.startswith("<"):
            return None
        if not paths.is_file_path(path):
            return path
        key = paths.norm(path)
        for r in sorted((paths.norm(r) for r in self.bundle_roots), key=len, reverse=True):
            if key.startswith(r):
                return path[len(path) - (len(key) - len(r)):]
        return None

    def bundled_stdlib_module(self, path: Optional[str]) -> Optional[str]:
        """Dotted module name of a standard-library file inside a bundled runtime
        (``encodings\\cp1252.py`` -> ``encodings.cp1252``), else None."""
        rel = self.bundle_relative(path)
        if not rel:
            return None
        parts = [p for p in re.split(r"[\\/]", rel) if p]
        if not parts or any(p in (".", "..") for p in parts):
            return None
        if parts[0].lower().endswith(".zip"):  # <root>\base_library.zip\encodings\...
            parts = parts[1:]
        if not parts:
            return None
        parts[-1] = CODE_EXT.sub("", parts[-1]).split(".")[0]  # _socket.cp312-win_amd64.pyd
        if parts[-1] == "__init__":
            parts = parts[:-1]
        if not parts or parts[0] not in self.stdlib_names:
            return None
        return ".".join(parts)


def _list_strs(mem: Mem, rt: RuntimeInfo, dec: Decoder, types: TypeResolver, lst: Optional[int]) -> List[str]:
    o = rt.offsets
    if not is_canonical_user_ptr(lst) or types.name(mem.ptr(lst + types.ob_type)) != "list":
        return []
    n, items = mem.i64(lst + o.get("list_object", "ob_size")), mem.ptr(lst + o.get("list_object", "ob_item"))
    if n is None or not 0 < n <= MAX_PATH_ENTRIES or not is_canonical_user_ptr(items):
        return []
    raw = mem.read(items, 8 * n) or b""
    out = []
    for (p,) in struct.iter_unpack("<Q", raw):
        s = dec.str_at(p, 1024)
        if s is not None:
            out.append(s)
    return out


def _set_strs(mem: Mem, rt: RuntimeInfo, types: TypeResolver, s: Optional[int]) -> List[str]:
    if not is_canonical_user_ptr(s) or types.name(mem.ptr(s + types.ob_type)) not in ("frozenset", "set"):
        return []
    v = ValueReader(mem, rt, types)
    return [x for x in (v.str_(p, 128) for p in v.set_items(s, MAX_STDLIB_NAMES)) if x]


def lib_paths(mem: Mem, rt: RuntimeInfo, interp: Optional[InterpreterInfo] = None) -> LibPaths:
    ver = rt.version
    if ver is None:
        return LibPaths()
    mm = f"{ver.major}.{ver.minor}"
    windows = rt.platform == "windows"
    if windows:
        # python.org layout: <prefix>\pythonXY.dll, <prefix>\Lib\, <prefix>\DLLs\, <prefix>\pythonXY.zip
        # (embeddable), <prefix>\Lib\site-packages\. VAD names carry no drive; paths.under ignores it.
        def std_dirs(p: str) -> set:
            p = p.rstrip("\\/")
            return {p + "\\Lib\\", p + "\\DLLs\\", f"{p}\\python{ver.major}{ver.minor}.zip\\"}

        def site_dirs(p: str) -> set:
            return {p.rstrip("\\/") + "\\Lib\\site-packages\\"}

        image_prefix = paths.dirname(rt.image) if rt.image else ""
        stdlib = (std_dirs(image_prefix) if image_prefix else set()) | {"<frozen "}
        site = site_dirs(image_prefix) if image_prefix else set()
    else:
        def std_dirs(p: str) -> set:
            return {f"{p.rstrip('/')}/lib/python{mm}/"}

        def site_dirs(p: str) -> set:
            return {f"{p.rstrip('/')}/lib/python{mm}/{d}/" for d in SITE_DIRS}

        image_prefix = posixpath.dirname(posixpath.dirname(rt.image)) if rt.image else "/usr"
        stdlib = {f"{image_prefix}/lib/python{mm}/", f"/usr/lib/python{mm}/", f"/usr/local/lib/python{mm}/", "<frozen "}
        site = {f"{p}/lib/python{mm}/{d}/" for p in (image_prefix, "/usr", "/usr/local") for d in SITE_DIRS}
        site.add("/usr/lib/python3/dist-packages/")
    res = LibPaths()
    interp = interp or (rt.interpreters[0] if rt.interpreters else None)
    if interp is not None and interp.sysdict and rt.offsets is not None:
        types = TypeResolver(mem, rt)
        dec, dicts = Decoder(mem, rt, types), DictReader(mem, rt)
        sysd = {}
        for k, v in dicts.items(interp.sysdict, 1 << 12):
            ks = dec.str_at(k, 64)
            if ks in ("prefix", "exec_prefix", "base_prefix", "base_exec_prefix", "path", "stdlib_module_names"):
                sysd[ks] = v
        for k in ("base_prefix", "base_exec_prefix"):
            p = dec.str_at(sysd.get(k), 1024)
            if paths.is_file_path(p):
                stdlib.update(std_dirs(p))
        for k in ("prefix", "exec_prefix"):
            p = dec.str_at(sysd.get(k), 1024)
            if paths.is_file_path(p):
                site.update(site_dirs(p))
                res.sys_prefix = res.sys_prefix or p
        res.sys_path = _list_strs(mem, rt, dec, types, sysd.get("path"))
        sep = "\\" if windows else "/"
        site.update(e.rstrip("\\/") + sep for e in res.sys_path
                    if paths.is_file_path(e) and paths.norm(e).rstrip("\\/").endswith(SITE_DIRS))
        archives = [e.rstrip("\\/") for e in res.sys_path
                    if paths.is_file_path(e) and BUNDLE_ARCHIVE.match(paths.basename(e.rstrip("\\/")))]
        if archives:
            stdlib.update(a + sep for a in archives)
            res.bundle_roots = tuple(sorted({paths.dirname(a) + sep for a in archives if paths.dirname(a)}))
            res.stdlib_names = frozenset(_set_strs(mem, rt, types, sysd.get("stdlib_module_names")))  # 3.10+
    res.stdlib, res.site = tuple(sorted(stdlib)), tuple(sorted(site))
    return res
