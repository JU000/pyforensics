"""linux.python.structural - identify CPython objects by layout, not by ob_type/tp_name.

Walks every GC list of every interpreter, recognises modules and functions by
their structural invariants and reports where the claimed type disagrees
(type pointer swap), heap types named like built-ins (type name spoofing),
module objects outside ``sys.modules`` (mimicry), substituted ``sys.modules``
entries or ``__builtins__`` (namespace substitution), functions whose globals
are no module's namespace (dict-only execution) and objects resurrected by
their finalizer. See ``pyforensics/structural.py`` for the exact invariants.
"""

import logging
from typing import Iterator, List, Tuple

from volatility3.framework import interfaces, renderers
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux.python import runtime as runtime_plugin
from volatility3.plugins.pyforensics import memory, structural


class Structural(interfaces.plugins.PluginInterface):
    """Type-independent identification of CPython modules/functions and type-spoofing checks."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 3, 0)
    _rt = runtime_plugin.PythonRuntime  # OS adapter: windows.python.* subclasses swap it

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *cls._rt.os_requirements(),
        ]

    @property
    def _log(self) -> logging.Logger:
        """Logger of the running plugin's module, so windows.python.* messages carry its name."""
        return logging.getLogger(type(self).__module__)

    def _generator(self, tasks) -> Iterator[Tuple[int, tuple]]:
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
                        self._log.warning(f"pid {pid}: free-threaded build not supported by python.structural (supported: python.runtime, python.remotedebug)")
                        continue
                    for interp in rt.interpreters:
                        for f in structural.Structural(mem, rt, interp).analyse():
                            yield 0, (pid, comm, str(rt.version), interp.id if interp.id is not None else -1,
                                      f.check, f.technique, f.severity, format_hints.Hex(f.address),
                                      f.claimed, f.structure, f.name, f.detail)
            except Exception as e:  # noqa: BLE001 - one bad process must not end the run
                self._log.warning(f"pid {self._rt.safe_pid(task)}: skipped after {type(e).__name__}: {e}")

    def run(self):
        tasks = self._rt.list_procs(self.context, self.config)
        return renderers.TreeGrid(
            [
                ("PID", int), ("Process", str), ("Version", str), ("InterpID", int), ("Check", str),
                ("Technique", str), ("Severity", str), ("Address", format_hints.Hex), ("Claimed", str),
                ("Structure", str), ("Name", str), ("Detail", str),
            ],
            self._generator(tasks),
        )
