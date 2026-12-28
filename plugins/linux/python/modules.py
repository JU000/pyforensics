"""linux.python.modules - module inventory of each CPython interpreter (3.8-3.15).

One row per ``sys.modules`` entry: kind (builtin / frozen / extension / source /
bytecode / namespace / c-module / dynamic), tier of its file (stdlib / site / app),
loader, alias (``os.path`` -> ``posixpath``) and notes (not a module object,
standard-library name loaded from elsewhere,
``__file__`` vs ``__spec__.origin`` mismatch, created at run time). ``--hidden``
also lists module objects that are alive on the GC lists but absent from
``sys.modules``; ``--app-only`` keeps rows that are not standard library.

``--verify`` compares the code of each source module with its ``.py`` and ``.pyc`` in the
kernel's file cache and adds the column *File check* (``py:<result> pyc:<result>``):
``match(n)`` / ``differs(n)`` for n code objects (details in Notes), ``no code in memory``,
or why there is no comparison: ``not cached``, ``partial n/m`` (pages), ``absent`` (the kernel
recorded that there is no such file), ``not found`` (no trace of the path), ``not parsed``.
The ``.pyc`` comparison is exact, the ``.py`` comparison is structural (names, constants,
lines). A difference can also be an upgrade under a running process.
"""

import logging
from typing import Iterator, List, Tuple

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux.python import runtime as runtime_plugin
from volatility3.plugins.pyforensics import code as pycode
from volatility3.plugins.pyforensics import memory, modules, values


class Modules(interfaces.plugins.PluginInterface):
    """Python modules per interpreter: kind, origin tier, loader and anomalies."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 4, 0)
    _rt = runtime_plugin.PythonRuntime  # OS adapter: windows.python.* subclasses swap it

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *cls._rt.os_requirements(),
            requirements.BooleanRequirement(
                name="hidden", description="Also list module objects on the GC lists missing from sys.modules",
                default=False, optional=True,
            ),
            requirements.BooleanRequirement(
                name="app-only", description="Skip builtin, frozen, C and standard-library modules (modules with notes are kept)",
                default=False, optional=True,
            ),
            requirements.BooleanRequirement(
                name="verify", description="Compare module code with the .py / .pyc in the OS file cache",
                default=False, optional=True,
            ),
        ]

    @property
    def _log(self) -> logging.Logger:
        """Logger of the running plugin's module, so windows.python.* messages carry its name."""
        return logging.getLogger(type(self).__module__)

    def _generator(self, tasks) -> Iterator[Tuple[int, tuple]]:
        hidden = self.config.get("hidden", False)
        app_only = self.config.get("app-only", False)
        verify = self.config.get("verify", False)
        self._pairs: dict = {}
        for task in self._rt.iter_procs(self, tasks):
            try:
                layer_name, runtimes = self._rt.find_runtimes(self.context, task)
                runtimes = [rt for rt in runtimes if rt.offsets is not None]
                if not runtimes:
                    continue
                pid, comm = self._rt.proc_pid(task), self._rt.proc_name(task)
                mem = memory.Mem(memory.VolLayerReader(self.context, layer_name))
                for rt in runtimes:
                    if rt.free_threaded:
                        self._log.warning(f"pid {pid}: free-threaded build not supported by python.modules (supported: python.runtime, python.remotedebug)")
                        continue
                    vr = values.ValueReader(mem, rt)
                    checker = self._checker(task, mem, rt) if verify else None
                    for interp in rt.interpreters:
                        inv = modules.ModuleInventory(mem, rt, interp, vr)
                        entries = list(inv.listed())
                        if hidden:
                            entries += list(inv.hidden({e.key: e.address for e in entries}))
                        for e in entries:
                            if app_only and (e.kind in ("builtin", "frozen", "c-module") or e.tier == "stdlib") \
                                    and not e.notes:
                                continue
                            check = (checker.verify(e) if checker else "-",) if verify else ()
                            yield 0, (pid, comm, str(rt.version), interp.id if interp.id is not None else -1,
                                      e.key, format_hints.Hex(e.address), "yes" if e.listed else "no", e.kind,
                                      e.tier or "-", e.file or e.origin or "", e.loader, e.alias or "",
                                      *check, "; ".join(e.notes))
            except Exception as e:  # noqa: BLE001 - one bad process must not end the run
                self._log.warning(f"pid {self._rt.safe_pid(task)}: skipped after {type(e).__name__}: {e}")

    def _checker(self, task, mem, rt):
        """File comparison for one process, or None when its files cannot be looked up."""
        try:
            writable = [(m.start, m.end) for m in self._rt.task_mappings(self.context, task) if m.writable]
            return modules.FileVerifier(pycode.CodeAnalyzer(mem, rt, writable), self._rt.file_reader(self, task),
                                        self._pairs)
        except Exception as e:  # noqa: BLE001 - e.g. an exiting process without fs / namespaces
            self._log.warning(f"pid {self._rt.safe_pid(task)}: --verify not possible ({type(e).__name__}: {e})")
            return None

    def run(self):
        tasks = self._rt.list_procs(self.context, self.config)
        return renderers.TreeGrid(
            [
                ("PID", int), ("Process", str), ("Version", str), ("InterpID", int), ("Name", str),
                ("Module", format_hints.Hex), ("Listed", str), ("Kind", str), ("Tier", str),
                ("File", str), ("Loader", str), ("Alias", str),
                *([("File check", str)] if self.config.get("verify", False) else []), ("Notes", str),
            ],
            self._generator(tasks),
        )
