"""linux.python.remotedebug - PEP 768 (sys.remote_exec) injection residue, CPython 3.14+.

Reports, per Python process:
  * script paths left in PyThreadState.remote_debugger_support (pending or already run),
  * freed 512-byte pymalloc copies of the path made by _PyRunRemoteDebugger,
  * optional ``--needle`` strings (IOCs / experiment ground truth) with pymalloc block state.
"""

import logging
from typing import Iterator, List, Tuple

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux.python import runtime as runtime_plugin
from volatility3.plugins.pyforensics import memory, pymalloc, remotedebug


class RemoteDebug(interfaces.plugins.PluginInterface):
    """Finds PEP 768 sys.remote_exec() injection residue in CPython 3.14+ processes."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 1, 0)
    _rt = runtime_plugin.PythonRuntime  # OS adapter: windows.python.* subclasses swap it

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *cls._rt.os_requirements(),
            requirements.BooleanRequirement(
                name="no-freed", description="Skip the freed pymalloc block scan", default=False, optional=True
            ),
            requirements.BooleanRequirement(
                name="sources",
                description="Always scan freed bytes objects for Python source (default: only when residue is found)",
                default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="dump", description="Write recovered script sources to files", default=False, optional=True
            ),
            requirements.ListRequirement(
                name="needle",
                description="Extra strings to locate (IOCs / ground truth), reported with block state",
                element_type=str,
                optional=True,
            ),
        ]

    @property
    def _log(self) -> logging.Logger:
        """Logger of the running plugin's module, so windows.python.* messages carry its name."""
        return logging.getLogger(type(self).__module__)

    def _generator(self, tasks) -> Iterator[Tuple[int, tuple]]:
        needles = [n.encode() for n in (self.config.get("needle") or [])]
        scan_freed = not self.config.get("no-freed", False)
        for task in self._rt.iter_procs(self, tasks):
            try:
                layer_name, runtimes = self._rt.find_runtimes(self.context, task)
                runtimes = [
                    rt for rt in runtimes
                    if rt.offsets is not None and "debugger_support" in rt.offsets.fields
                ]
                if not runtimes:
                    continue
                pid = self._rt.proc_pid(task)
                comm = self._rt.proc_name(task)
                mem = memory.Mem(memory.VolLayerReader(self.context, layer_name))
                ranges = pymalloc.anon_writable_ranges(
                    self._rt.task_mappings(self.context, task)
                )
                for rt in runtimes:
                    if rt.free_threaded:
                        self._log.warning(f"pid {pid}: free-threaded build uses mimalloc; freed-copy scan skipped")
                    recovered: list = []
                    findings = remotedebug.analyse(
                        mem, rt, ranges, scan_freed=scan_freed and not rt.free_threaded, needles=needles,
                        sources=True if self.config.get("sources", False) else None, recovered=recovered,
                    )
                    dumped = {}
                    if self.config.get("dump", False):
                        for finding, text in recovered:
                            fname = f"pid.{pid}.freed-source.{finding.address:#x}.py"
                            with self.open(fname) as fh:
                                fh.write(text)
                            dumped[finding.address] = fname
                    for f in findings:
                        detail = f.detail + (f"; dumped to {dumped[f.address]}" if f.address in dumped else "")
                        yield 0, (
                            pid,
                            comm,
                            str(rt.version),
                            f.tid if f.tid is not None else renderers.NotApplicableValue(),
                            f.kind,
                            format_hints.Hex(f.address),
                            f.state,
                            f.value,
                            detail,
                        )
            except Exception as e:  # noqa: BLE001 - one bad process must not end the run
                self._log.warning(f"pid {self._rt.safe_pid(task)}: skipped after {type(e).__name__}: {e}")

    def run(self):
        tasks = self._rt.list_procs(self.context, self.config)
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("Version", str),
                ("TID", int),
                ("Kind", str),
                ("Address", format_hints.Hex),
                ("State", str),
                ("Value", str),
                ("Detail", str),
            ],
            self._generator(tasks),
        )
