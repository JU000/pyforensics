"""Files of a Linux process in the kernel's page cache (``python.modules --verify``).

A path is resolved the way the process saw it: from its own root directory (or, for a
relative path, its working directory) through the dentry cache, across the mounts of its
mount namespace and through symbolic links - so a path inside a container is looked up in
that container's file system. Only the directories on the way are read, not the whole
dentry tree. Kernel structures come from Volatility's symbol table.

Not found here: files on ``overlayfs`` keep their pages at the inode of the underlying
layer, so they show up as ``not cached``.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from .filecheck import MAX_SOURCE, CachedFile

PAGE = 0x1000
MAX_LINKS = 40  # symbolic links followed for one path, as in the kernel
MAX_CHILDREN = 1 << 16
MAX_MOUNTS = 1 << 14


class DentryCache:
    """Children of the directories read so far, shared by the processes of one image."""

    def __init__(self):
        self._children: Dict[int, Dict[str, object]] = {}

    def child(self, dentry, name: str):
        key = int(dentry.vol.offset)
        known = self._children.get(key)
        if known is None:
            known = self._children[key] = {}
            try:
                for n, d in enumerate(dentry.get_subdirs()):
                    if n >= MAX_CHILDREN:
                        break
                    try:
                        s = d.d_name.name_as_str()
                        if s not in known or not int(known[s].d_inode):  # positive entry wins
                            known[s] = d
                    except Exception:  # noqa: BLE001 - paged out or reused entry
                        continue
            except Exception:  # noqa: BLE001 - broken list: keep what was read
                pass
        return known.get(name)


class ProcessFiles:
    def __init__(self, task, cache: Optional[DentryCache] = None):
        self.cache = cache or DentryCache()
        self.root = self._place(task.fs.root)
        self.cwd = self._place(task.fs.pwd)
        self.mounted: Dict[Tuple[int, int], Tuple[int, object]] = {}  # (vfsmount, dentry) -> mounted root
        self.above: Dict[int, Tuple[int, object]] = {}  # vfsmount -> where it is mounted
        for n, m in enumerate(task.nsproxy.mnt_ns.get_mount_points()):
            if n >= MAX_MOUNTS:
                break
            try:
                me = int(m.mnt.vol.offset)
                if not m.has_parent():
                    continue
                parent = int(m.get_mnt_parent().dereference().mnt.vol.offset)
                point = m.get_mnt_mountpoint().dereference()
                self.mounted[(parent, int(point.vol.offset))] = (me, m.mnt.mnt_root.dereference())
                self.above[me] = (parent, point)
            except Exception:  # noqa: BLE001 - smeared mount entry
                continue

    @staticmethod
    def _place(path) -> Tuple[int, object]:
        return int(path.mnt), path.dentry.dereference()

    def _enter(self, at: Tuple[int, object]) -> Tuple[int, object]:
        for _ in range(MAX_LINKS):  # mounts can be stacked on one directory
            up = self.mounted.get((at[0], int(at[1].vol.offset)))
            if up is None:
                break
            at = up
        return at

    def _parent(self, at: Tuple[int, object]) -> Tuple[int, object]:
        for _ in range(MAX_LINKS):
            if at[0] == self.root[0] and at[1].vol.offset == self.root[1].vol.offset:
                return at  # ``/..`` is ``/``
            if not at[1].is_root():
                return at[0], at[1].d_parent.dereference()
            if at[0] not in self.above:
                return at
            at = self.above[at[0]]
        return at

    def resolve(self, path: str):
        """``(dentry, absent, broken link)``: the entry of ``path`` or None; ``absent`` when the
        kernel holds a negative entry (it looked the name up and there was no such file)."""
        parts = [p for p in path.split("/") if p]
        todo: List[str] = parts[::-1]
        at = self._enter(self.root) if path.startswith("/") else self.cwd
        links = 0
        while todo:
            name = todo.pop()
            if name == ".":
                continue
            if name == "..":
                at = self._parent(at)
                continue
            d = self.cache.child(at[1], name)
            if d is None:
                return None, False, ""
            if not int(d.d_inode):
                return None, True, ""
            inode = d.d_inode.dereference()
            if inode.is_link:
                links += 1
                target = self._link(inode)
                if target is None or links > MAX_LINKS:
                    return None, False, "/" + "/".join(parts[:len(parts) - len(todo)]) if links == 1 else ""
                todo += [p for p in target.split("/") if p][::-1]
                if target.startswith("/"):
                    at = self._enter(self.root)
                continue
            at = self._enter((at[0], d))
        return at[1], False, ""

    @staticmethod
    def _link(inode) -> Optional[str]:
        if not (inode.has_member("i_link") and int(inode.i_link)):
            size = int(inode.i_size)  # long target (ext4: 60 bytes or more): a page of the link itself
            for idx, content in inode.get_contents() if 0 < size < PAGE else ():
                if idx == 0:
                    return content[:size].decode("utf-8", "replace")
            return None
        return inode.i_link.dereference().cast("string", max_length=4096, encoding="utf-8", errors="replace")

    def read(self, path: str) -> CachedFile:
        out = CachedFile(path)
        try:
            dentry, absent, out.broken_link = self.resolve(path)
            if dentry is None:
                out.state = "absent" if absent else "unknown"
                return out
            inode = dentry.d_inode.dereference()
            if not inode.is_reg:
                return out
            out.size = int(inode.i_size)
            out.mtime = inode.get_modification_time().timestamp()
            out.changed = inode.get_change_time().timestamp()
            read_pages(out, inode.get_contents() if out.size else ())
        except Exception:  # noqa: BLE001 - paged out / smeared kernel object
            if out.data is None and out.state == "unknown" and out.size is not None:
                out.state = "not cached"
        return out


def read_pages(out: CachedFile, chunks, page: int = PAGE) -> None:
    """Assemble ``(page index, bytes)`` chunks into ``out``: data only when no page is missing."""
    size = out.size or 0
    need = (size + page - 1) // page
    out.state = "not cached"
    if size > MAX_SOURCE:
        out.state = "too large"
        return
    buf, have = bytearray(size), set()
    for idx, content in chunks:
        at = idx * page
        if not 0 <= at < size or idx in have:
            continue
        part = content[:min(page, size - at)]
        if len(part) == min(page, size - at):
            buf[at:at + len(part)] = part
            have.add(idx)
    out.pages = f"{len(have)}/{need}"
    if len(have) == need:
        out.state, out.data = "cached", bytes(buf)
    elif have:
        out.state = "partial"
