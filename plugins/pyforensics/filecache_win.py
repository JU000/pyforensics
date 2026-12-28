"""Files in the Windows file cache (``python.modules --verify``).

The cache manager and the memory manager keep a file's pages after the handle is closed, and
the ``_FILE_OBJECT`` with them. The objects are found by Volatility's pool scan and indexed
by path; the pages come from the shared cache map and the data section's control area. A
``_FILE_OBJECT`` names a path without its drive letter: the same path on two volumes cannot be
told apart, and then the copy with the most pages is used. Windows keeps no time stamps there.

The file's length is in the shared cache map, which goes away before the pages do; the section
that remains is sized in units of 256 KiB. Then the pages from the start of the file up to the
first gap are used: a source file is complete when they end in the zero padding of its last page,
a ``.pyc`` when its marshal stream ends inside them (decided by the caller).
"""

from __future__ import annotations

from typing import Callable, Dict, Iterable, List, Optional

from . import paths
from .filecheck import MAX_SOURCE, CachedFile

PAGE = 0x1000


class FileIndex:
    """``_FILE_OBJECT`` index of one image, built on first use."""

    def __init__(self, context, primary_layer: str, scan: Callable[[], Iterable]):
        self.context, self.primary = context, context.layers[primary_layer]
        self.physical = context.layers[self.primary.config["memory_layer"]]
        self.scan = scan
        self._index: Optional[Dict[str, List[object]]] = None

    def _objects(self, path: str) -> List[object]:
        if self._index is None:
            self._index = {}
            for obj in self.scan():
                try:
                    name = str(obj.FileName.String)
                except Exception:  # noqa: BLE001 - name paged out
                    continue
                if name.lower().endswith((".py", ".pyw", ".pyc")):
                    self._index.setdefault(paths.norm(name), []).append(obj)
        return self._index.get(paths.norm(path), [])

    def read(self, path: str) -> CachedFile:
        best = CachedFile(path)
        rank = {"unknown": 0, "not cached": 1, "partial": 2, "cached": 3}
        seen = set()
        for obj in self._objects(path):
            try:
                key = int(obj.SectionObjectPointer)
                if key in seen:
                    continue
                seen.add(key)
                f = self._content(path, obj)
            except Exception:  # noqa: BLE001 - reused or paged-out object
                f = CachedFile(path, "not cached")
            if rank[f.state] > rank[best.state]:
                best = f
        return best

    def _content(self, path: str, obj) -> CachedFile:
        out = CachedFile(path, "not cached")
        pages: Dict[int, bytes] = {}
        exact = None
        sop = obj.SectionObjectPointer
        try:
            scm = sop.SharedCacheMap.dereference().cast("_SHARED_CACHE_MAP")
            if scm.is_valid():
                exact = int(scm.FileSize.QuadPart)
                self._collect(pages, scm.get_available_pages(), self.primary)
        except Exception:  # noqa: BLE001 - no cache map (only a section)
            pass
        try:
            area = sop.DataSectionObject.dereference().cast("_CONTROL_AREA")
            if area.is_valid():
                self._collect(pages, area.get_available_pages(), self.physical)
        except Exception:  # noqa: BLE001
            pass
        assemble(out, pages, exact)
        return out

    @staticmethod
    def _collect(pages: Dict[int, bytes], parts, layer) -> None:
        for at, offset, length in parts:
            if not 0 <= int(offset) < MAX_SOURCE:
                continue
            for k in range(0, int(length), PAGE):
                idx = (int(offset) + k) // PAGE
                if idx not in pages:
                    try:
                        pages[idx] = layer.read(int(at) + k, PAGE)
                    except Exception:  # noqa: BLE001 - page not resident
                        continue


def assemble(out: CachedFile, pages: Dict[int, bytes], size: Optional[int]) -> None:
    """Fill ``out`` from the resident pages; ``size`` is the file's length if known."""
    if size is not None:
        if not 0 < size <= MAX_SOURCE:
            return
        need = (size + PAGE - 1) // PAGE
        have = sum(1 for i in range(need) if i in pages)
        out.size, out.pages = size, f"{have}/{need}"
        if have == need:
            out.data, out.state = b"".join(pages[i] for i in range(need))[:size], "cached"
        elif have:
            out.state = "partial"
        return
    n = 0
    while n in pages:
        n += 1
    if not pages:
        return
    out.pages, out.state = f"{len(pages)}/?", "partial"
    data = b"".join(pages[i] for i in range(n))
    if out.path.lower().endswith(".pyc"):
        if data:
            out.data, out.state = data, "cached"
    else:
        text = data.rstrip(b"\0")
        if 0 < len(data) - len(text) < PAGE and b"\0" not in text:
            out.data, out.state = text, "cached"
