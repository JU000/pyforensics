"""linux.markerscan - ground-truth helper for experiments (not part of the submission).

Finds every occurrence of the given ASCII markers in the memory of the selected
processes and names the mapping each hit lies in. Used to establish an upper bound
("is the marker anywhere in this process?") before scoring what the pyforensics
plugins attribute.
"""

from typing import List

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.layers import scanners
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux import pslist
from volatility3.plugins.linux.python import runtime as runtime_plugin


class MarkerScan(interfaces.plugins.PluginInterface):
    _required_framework_version = (2, 0, 0)
    _version = (0, 1, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(name="kernel", description="Linux kernel", architectures=["Intel64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(4, 0, 0)),
            requirements.ListRequirement(name="pid", element_type=int, optional=True, description="PIDs"),
            requirements.ListRequirement(name="marker", element_type=str, description="ASCII markers"),
        ]

    def _generator(self, tasks):
        pats = [m.encode() for m in self.config["marker"]]
        for task in tasks:
            try:
                layer_name = task.add_process_layer()
            except Exception:  # noqa: BLE001
                continue
            if layer_name is None:
                continue
            layer = self.context.layers[layer_name]
            pid, comm = int(task.pid), utility.array_to_string(task.comm)
            for m in runtime_plugin.PythonRuntime.task_mappings(self.context, task):
                try:
                    hits = list(layer.scan(self.context, scanners.MultiStringScanner(pats),
                                           sections=[(m.start, m.end - m.start)]))
                except Exception:  # noqa: BLE001
                    continue
                for addr, pat in hits:
                    yield 0, (pid, comm, pat.decode(), format_hints.Hex(addr), m.path or "", m.writable)

    def run(self):
        f = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        tasks = pslist.PsList.list_tasks(self.context, self.config["kernel"], filter_func=f)
        return renderers.TreeGrid([("PID", int), ("Process", str), ("Marker", str), ("Address", format_hints.Hex),
                                   ("Mapping", str), ("Writable", bool)], self._generator(tasks))
