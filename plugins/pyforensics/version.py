"""CPython version helpers (PY_VERSION_HEX and version strings)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

_LEVELS = {0xA: "a", 0xB: "b", 0xC: "rc", 0xF: ""}


@dataclass(frozen=True, order=True)
class PyVersion:
    major: int
    minor: int
    micro: Optional[int] = None
    level: int = 0xF
    serial: int = 0

    @classmethod
    def from_hex(cls, value: int) -> "PyVersion":
        """Decode PY_VERSION_HEX: 0xMMmmuuLS (major, minor, micro, level, serial)."""
        return cls(
            (value >> 24) & 0xFF,
            (value >> 16) & 0xFF,
            (value >> 8) & 0xFF,
            (value >> 4) & 0xF,
            value & 0xF,
        )

    def to_hex(self) -> int:
        return (
            (self.major << 24)
            | (self.minor << 16)
            | ((self.micro or 0) << 8)
            | (self.level << 4)
            | self.serial
        )

    @property
    def minor_tuple(self):
        return (self.major, self.minor)

    def is_plausible(self) -> bool:
        return self.major == 3 and 0 <= self.minor <= 30 and self.level in _LEVELS

    def __str__(self) -> str:
        if self.micro is None:
            return f"{self.major}.{self.minor}"
        tail = _LEVELS.get(self.level, "?")
        if tail:
            tail += str(self.serial)
        return f"{self.major}.{self.minor}.{self.micro}{tail}"


_IMAGE_RE = re.compile(r"python(\d)\.(\d+)(t?)")
_WIN_DLL_RE = re.compile(r"^python(\d)(\d+)(t?)(?:_d)?\.dll$", re.I)  # python313.dll, python313t.dll


def _base(path: Optional[str]) -> str:
    return re.split(r"[\\/]", path or "")[-1]


def _match(path: Optional[str]):
    base = _base(path)
    return _WIN_DLL_RE.match(base) or _IMAGE_RE.search(base)


def version_from_image_path(path: Optional[str]) -> Optional[PyVersion]:
    """``/usr/lib/x86_64-linux-gnu/libpython3.12.so.1.0`` or ``python312.dll`` -> 3.12
    (minor only)."""
    m = _match(path)
    if not m:
        return None
    return PyVersion(int(m.group(1)), int(m.group(2)))


def is_python_image(path: Optional[str]) -> bool:
    """True for the interpreter binary or libpython / pythonXY.dll, False for extension modules."""
    if not path:
        return False
    if path.startswith("/"):
        base = _base(path)
        if ".cpython-" in base or base.endswith((".py", ".pyc")):
            return False
        return base.startswith(("python", "libpython"))
    if path.startswith("\\") or re.match(r"^[A-Za-z]:[\\/]", path):
        base = _base(path).lower()
        return base.startswith("python") and base.endswith((".exe", ".dll"))
    return False


def free_threaded_from_image_path(path: Optional[str]) -> bool:
    m = _match(path)
    return bool(m and m.group(3))
