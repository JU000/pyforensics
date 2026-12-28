"""linux.python.code - code-centric view of CPython processes.

Lists code objects that are not attached to any live function, frame,
generator or enclosing code object (``unattached``), code objects left in
freed memory, and code with a synthetic filename (``<string>``...). It also
finds marshalled code - ``bytes`` objects or ``.pyc`` images in memory that
decode to a code object of the process's own Python version (pure-Python,
version-aware marshal reader; nothing is executed).

``--dump`` writes each reported code object / marshal blob as a ``.pyc`` of the
target version (3.11+ bytecode is de-specialised first). A freed code object is
rebuilt as far as memory allows: constants, names and fields that were reused are
written as ``'<pyf-lost>'`` and the Detail column says ``partial``. Up to 3.10 the
bytecode is a separate object that may itself be gone: the ``.pyc`` then has empty
bytecode and keeps the constants and names (Detail: ``bytecode lost``).
"""

import logging
from typing import Iterator, List, Tuple

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux.python import runtime as runtime_plugin
from volatility3.plugins.pyforensics import code as pycode
from volatility3.plugins.pyforensics import libpaths, marshal_fmt, memory, paths


class Code(interfaces.plugins.PluginInterface):
    """Finds unattached, freed and marshalled CPython code objects."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 2, 0)
    _rt = runtime_plugin.PythonRuntime  # OS adapter: windows.python.* subclasses swap it

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *cls._rt.os_requirements(),
            requirements.BooleanRequirement(
                name="all", description="List every code object, not only flagged ones", default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="no-marshal", description="Skip marshal probing", default=False, optional=True
            ),
            requirements.BooleanRequirement(
                name="refs", description="Count pointers to unattached code objects (slower)", default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="dump", description="Write reported code objects / marshal blobs as .pyc", default=False,
                optional=True,
            ),
        ]

    def _write(self, name: str, data: bytes) -> str:
        try:
            with self.open(name) as f:
                f.write(data)
            return name
        except Exception as e:  # noqa: BLE001
            self._log.warning(f"cannot write {name}: {e}")
            return ""

    @property
    def _log(self) -> logging.Logger:
        """Logger of the running plugin's module, so windows.python.* messages carry its name."""
        return logging.getLogger(type(self).__module__)

    def _generator(self, tasks) -> Iterator[Tuple[int, tuple]]:
        show_all = self.config.get("all", False)
        for task in self._rt.iter_procs(self, tasks):
            try:
                layer_name, runtimes = self._rt.find_runtimes(self.context, task)
                runtimes = [rt for rt in runtimes if rt.offsets is not None]
                if not runtimes:
                    continue
                pid, comm = self._rt.proc_pid(task), self._rt.proc_name(task)
                mem = memory.Mem(memory.VolLayerReader(self.context, layer_name))
                maps = self._rt.task_mappings(self.context, task)
                writable = [(m.start, m.end) for m in maps if m.writable]
                for rt in runtimes:
                    if rt.free_threaded:  # object header and allocator (mimalloc) differ
                        self._log.warning(f"pid {pid}: free-threaded build not supported by python.code (supported: python.runtime, python.remotedebug)")
                        continue
                    image = [(m.start, m.end) for m in maps if rt.image and m.path == rt.image]
                    fmaps = [(m.start, m.end, m.path) for m in maps
                             if m.writable and paths.is_file_path(m.path)]
                    ca = pycode.CodeAnalyzer(mem, rt, writable, image, fmaps)
                    ver = str(rt.version)
                    codes = ca.analyse(maps, self._rt.native_heaps(self.context, task, layer_name, mem))
                    lp = libpaths.lib_paths(mem, rt)
                    held = ca.holders([c.address for c in codes if "unattached" in c.tags])
                    ca.apply_holders(codes, held, lp.tier)
                    hits = [] if self.config.get("no-marshal") else ca.marshal_hits()
                    libs = lp.stdlib + lp.site
                    # frozen modules compiled into the interpreter image (e.g. __hello__ in static builds)
                    in_image = {id(h) for h in hits if any(s <= h.address < e for s, e in image)}
                    residue = [h for h in hits if id(h) in in_image or pycode.is_import_residue(h, libs, lp.tier)]
                    pycode.tag_marshal_origin(codes, [h for h in hits if h not in residue])
                    if not show_all:
                        hits = [h for h in hits if h not in residue]
                    shown = [c for c in codes if show_all or c.tags]
                    refs = ca.pointer_refs([c.address for c in shown if "unattached" in c.tags])                     if self.config.get("refs") else {}
                    self._log.info(f"pid {pid}: {len(codes)} code objects, {len(shown)} reported, "
                                f"{len(hits)} marshal streams ({len(residue)} import residue)")
                    for c in shown:
                        detail = []
                        if held.get(c.address):
                            detail.append("held-by=" + "|".join(held[c.address]))
                        if c.address in refs:
                            detail.append(f"ptr-refs={refs[c.address]}")
                        if self.config.get("dump"):
                            try:
                                pyc = ca.to_pyc(c.address, partial=c.state == "freed")
                                out = self._write(f"pid.{pid}.code.{c.address:x}.pyc", pyc)
                                if out:
                                    detail.append(f"dumped={out}")
                                if ca.last_lost:
                                    gone = any(x.startswith(pycode.BYTECODE_LOST) for x in ca.last_lost)
                                    detail.append(f"partial: {len(ca.last_lost)} unreadable item(s) "
                                                  f"written as {pycode.LOST!r}" +
                                                  (", bytecode lost (constants and names only)" if gone else ""))
                            except Exception as e:  # noqa: BLE001 - freed/reused memory must not stop the scan
                                detail.append(f"dump-failed: {e}")
                        yield 0, (pid, comm, ver, "code", format_hints.Hex(c.address), c.state,
                                  ",".join(sorted(c.reach)) or ("image" if c.in_image else "-"),
                                  c.qualname or c.name or "", c.filename or "", c.firstlineno,
                                  ",".join(c.tags), " ".join(detail))
                    for h in hits:
                        detail = pycode.summarize_code(h.code)
                        if self.config.get("dump") and ca.magic is not None and not all(
                                pycode.caches_fit(x.code, ca.caches) for x in h.code.walk()
                                if isinstance(x.code, bytes)):
                            detail += " not dumped: bytecode overruns its inline caches (would crash marshal.loads)"
                        elif self.config.get("dump") and ca.magic is not None:
                            out = self._write(f"pid.{pid}.marshal.{h.address:x}.pyc",
                                              marshal_fmt.pyc_header(ca.magic) + bytes(12) + h.raw)
                            if out:
                                detail += f" dumped={out}"
                        yield 0, (pid, comm, ver, f"marshal/{h.source}", format_hints.Hex(h.address), h.state,
                                  "-", h.code.qualname or h.code.name, h.code.filename, h.code.firstlineno,
                                  "marshalled-code" + (",image-data" if id(h) in in_image else
                                                       ",import-residue" if h in residue else ""),
                                  f"len={h.length} {detail}")
            except Exception as e:  # noqa: BLE001 - one bad process must not end the run
                self._log.warning(f"pid {self._rt.safe_pid(task)}: skipped after {type(e).__name__}: {e}")

    def run(self):
        tasks = self._rt.list_procs(self.context, self.config)
        return renderers.TreeGrid(
            [
                ("PID", int), ("Process", str), ("Version", str), ("Kind", str),
                ("Address", format_hints.Hex), ("State", str), ("Reach", str), ("Name", str),
                ("File", str), ("Line", int), ("Tags", str), ("Detail", str),
            ],
            self._generator(tasks),
        )

