"""linux.python.stack - Python call stacks per thread, optionally with local variables.

For each CPython thread (3.8-3.15, default builds): every Python frame from the
innermost outwards with function (qualified name on 3.11+), file and current line.
``--locals`` adds one row per local / cell / free variable with its value rendered
from memory (str, bytes, numbers, containers, functions with their default argument
values, instances with their attributes); ``--depth`` bounds how deep containers and
instances are expanded.
``--generators`` adds the frames of suspended generators, coroutines and async
generators found on the GC lists (TID 0, Origin ``coroutine:suspended`` ...): in
asyncio programs this is where the application's own logic waits.
"""

import logging
from typing import Iterator, List, Tuple

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux.python import runtime as runtime_plugin
from volatility3.plugins.pyforensics import memory, stack, values


class Stack(interfaces.plugins.PluginInterface):
    """Python call stacks (function, file, line) and local variable values per thread."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 3, 1)
    _rt = runtime_plugin.PythonRuntime  # OS adapter: windows.python.* subclasses swap it

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *cls._rt.os_requirements(),
            requirements.BooleanRequirement(
                name="locals", description="Also list local variables with their values", default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="generators", description="Also list suspended generator / coroutine frames",
                default=False, optional=True,
            ),
            requirements.IntRequirement(
                name="depth", description="Expansion depth for containers and instances (default 2)",
                default=2, optional=True,
            ),
            requirements.IntRequirement(
                name="max-text", description="Characters / bytes shown per str, bytes and bytearray value "
                "(default 200; 0 = whole value)", default=200, optional=True,
            ),
        ]

    @property
    def _log(self) -> logging.Logger:
        """Logger of the running plugin's module, so windows.python.* messages carry its name."""
        return logging.getLogger(type(self).__module__)

    def _generator(self, tasks) -> Iterator[Tuple[int, tuple]]:
        with_locals = self.config.get("locals", False)
        depth = self.config.get("depth", 2)
        with_gens = self.config.get("generators", False)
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
                        self._log.warning(f"pid {pid}: free-threaded build not supported by python.stack (supported: python.runtime, python.remotedebug)")
                        continue
                    vr = values.ValueReader(mem, rt, max_text=self.config.get("max-text", 200))
                    walker = stack.StackWalker(mem, rt, vr)
                    ver = str(rt.version)
                    for interp in rt.interpreters:
                        on_threads = set()
                        for th in interp.threads:
                            tid = th.native_thread_id or 0
                            for i, fr in enumerate(walker.frames(th, with_locals)):
                                on_threads.add(fr.address)
                                yield from self._rows(pid, comm, ver, tid, i, "thread", fr, vr, depth)
                        if not with_gens:
                            continue
                        for i, fr in enumerate(walker.suspended(interp, with_locals)):
                            if fr.address in on_threads:  # <=3.10: a running generator's frame
                                continue
                            yield from self._rows(pid, comm, ver, 0, i, f"{fr.kind}:{fr.state}", fr, vr, depth)
            except Exception as e:  # noqa: BLE001 - one bad process must not end the run
                self._log.warning(f"pid {self._rt.safe_pid(task)}: skipped after {type(e).__name__}: {e}")

    @staticmethod
    def _rows(pid, comm, ver, tid, i, origin, fr, vr, depth):
        head = (pid, comm, ver, tid, i, format_hints.Hex(fr.address), origin, fr.function, fr.filename,
                fr.line if fr.line is not None else -1)
        yield 0, head + ("", "", "")
        for loc in fr.locals:
            val = vr.render(loc.value, depth) if loc.value else "<unset>"
            yield 1, head + (loc.name, loc.kind, val)

    def run(self):
        tasks = self._rt.list_procs(self.context, self.config)
        return renderers.TreeGrid(
            [
                ("PID", int), ("Process", str), ("Version", str), ("TID", int), ("Index", int),
                ("Frame", format_hints.Hex), ("Origin", str), ("Function", str), ("File", str), ("Line", int),
                ("Variable", str), ("Kind", str), ("Value", str),
            ],
            self._generator(tasks),
        )
