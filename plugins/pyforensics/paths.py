"""File paths of both target platforms.

Linux mapping paths and ``co_filename`` values are POSIX (``/usr/lib/python3.12/os.py``).
Windows VAD file names have no drive (``\\pyf\\py313\\python313.dll``), while ``co_filename``
and ``sys.path`` entries do (``C:\\pyf\\py313\\Lib\\os.py``); Windows paths compare
case-insensitively. Nothing here touches the analysis host's file system.
"""

from __future__ import annotations

import re
from typing import Optional

_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")


def is_windows_path(path: Optional[str]) -> bool:
    return bool(path) and (_DRIVE.match(path) is not None or path.startswith("\\"))


def is_file_path(path: Optional[str]) -> bool:
    """An absolute file path (POSIX ``/...``, Windows ``C:\\...`` or ``\\...``), not a
    pseudo name such as ``[heap]``, ``Anonymous Mapping`` or ``<string>``."""
    return bool(path) and (path.startswith("/") or is_windows_path(path))


def basename(path: Optional[str]) -> str:
    if not path:
        return ""
    return re.split(r"[\\/]", path)[-1]


def dirname(path: Optional[str]) -> str:
    if not path:
        return ""
    parts = re.split(r"([\\/])", path)
    return "".join(parts[:-2]) if len(parts) >= 3 else ""


def norm(path: Optional[str]) -> str:
    """Comparison key: Windows paths lower-cased with ``\\`` separators and no drive letter
    (VAD names carry none), POSIX paths unchanged."""
    if not path:
        return ""
    if not is_windows_path(path):
        return path
    p = path.replace("/", "\\").lower()
    return p[2:] if _DRIVE.match(p) else p


def under(path: Optional[str], roots) -> bool:
    """``path`` starts with one of ``roots`` (directory prefixes ending in a separator)."""
    key = norm(path)
    return bool(key) and any(key.startswith(norm(r)) for r in roots if r)
