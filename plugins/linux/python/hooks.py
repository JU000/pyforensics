"""linux.python.hooks - interposition points of CPython interpreters that deviate from default.

Per interpreter: trace/profile functions per thread, sys.monitoring callbacks,
Python and C audit hooks (and emptied hook lists), PEP 523 eval_frame,
import hooks (meta_path, path_hooks, __import__), builtins replacements,
sys/threading hook functions, codec search functions, monkeypatched module
attributes, swapped ``__code__`` objects, instance attributes that hide methods,
signal handlers, logging filters and switched-off loggers. Each hook is described (function / C pointer,
file or mapping) and triaged: ``info`` when it originates from the interpreter installation,
``suspicious`` otherwise. See ``pyforensics/hooks.py``.
"""

import logging
from typing import Iterator, List, Tuple

from volatility3.framework import interfaces, renderers
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux.python import runtime as runtime_plugin
from volatility3.plugins.pyforensics import hooks, memory


class Hooks(interfaces.plugins.PluginInterface):
    """Hooks installed on CPython interpreters (trace, monitoring, audit, import, builtins, codecs, patches)."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 4, 0)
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
                maps = self._rt.task_mappings(self.context, task)
                for rt in runtimes:
                    if rt.free_threaded:
                        self._log.warning(f"pid {pid}: free-threaded build not supported by python.hooks (supported: python.runtime, python.remotedebug)")
                        continue
                    for interp in rt.interpreters:
                        for f in hooks.Hooks(mem, rt, interp, maps).analyse():
                            yield 0, (pid, comm, str(rt.version), interp.id if interp.id is not None else -1,
                                      f.check, f.mechanism, f.severity, f.target, format_hints.Hex(f.address),
                                      f.hook, f.origin, f.detail)
            except Exception as e:  # noqa: BLE001 - one bad process must not end the run
                self._log.warning(f"pid {self._rt.safe_pid(task)}: skipped after {type(e).__name__}: {e}")

    def run(self):
        tasks = self._rt.list_procs(self.context, self.config)
        return renderers.TreeGrid(
            [
                ("PID", int), ("Process", str), ("Version", str), ("InterpID", int), ("Check", str),
                ("Mechanism", str), ("Severity", str), ("Target", str), ("Address", format_hints.Hex),
                ("Hook", str), ("Origin", str), ("Detail", str),
            ],
            self._generator(tasks),
        )
