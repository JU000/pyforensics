"""linux.python.objects - module globals, classes and instances as object trees (3.8-3.15).

By default walks ``__main__``'s own definitions (names it merely imported are
skipped; ``--imported`` keeps them). ``--module`` picks other modules,
``--path a.b.c`` starts from any object reachable by attribute / key from a module
(``__main__.agent.memory``), ``--address`` from any object address another plugin printed
(a function: also its closure and, when no module owns them, its globals). Functions met on
the way that run in a namespace of no module get that namespace listed after the tree, as
``<path>.__globals__``. ``--depth`` bounds the tree, ``--instances`` adds the
live instances of every class on the way (GC lists), ``--dunders`` keeps dunder
names. Values come from memory with every layout taken from the offsets
provider: instance attributes in ``__dict__``, 3.11/3.12 managed dicts and split
values, and 3.13+ inline values.
"""

import logging
from typing import Iterator, List, Tuple

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux.python import runtime as runtime_plugin
from volatility3.plugins.pyforensics import memory, namespace, values


class Objects(interfaces.plugins.PluginInterface):
    """Object trees of Python module globals, classes, instances and containers."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 3, 0)
    _rt = runtime_plugin.PythonRuntime  # OS adapter: windows.python.* subclasses swap it

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *cls._rt.os_requirements(),
            requirements.ListRequirement(
                name="module", description="Modules to walk (default: __main__)", element_type=str,
                optional=True,
            ),
            requirements.ListRequirement(
                name="path", description="Dotted paths to start from (module.attr.key ...)", element_type=str,
                optional=True,
            ),
            requirements.ListRequirement(
                name="address", description="Object addresses to start from (0x..., as other plugins print them)",
                element_type=str, optional=True,
            ),
            requirements.IntRequirement(
                name="depth", description="Tree depth (default 2)", default=2, optional=True
            ),
            requirements.BooleanRequirement(
                name="instances", description="List live instances of each class (GC lists)", default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="imported", description="Keep names a module imported from elsewhere", default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="dunders", description="Keep dunder names", default=False, optional=True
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
        roots_mod = self.config.get("module") or []
        roots_path = self.config.get("path") or []
        roots_addr = [int(a, 0) for a in self.config.get("address") or []]
        if not roots_mod and not roots_path and not roots_addr:
            roots_mod = ["__main__"]
        depth = self.config.get("depth", 2)
        found_roots, searched = set(), False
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
                        self._log.warning(f"pid {pid}: free-threaded build not supported by python.objects (supported: python.runtime, python.remotedebug)")
                        continue
                    vr = values.ValueReader(mem, rt, max_text=self.config.get("max-text", 200))
                    for interp in rt.interpreters:
                        ns = namespace.Namespace(mem, rt, interp, vr, self.config.get("dunders", False),
                                                 self.config.get("imported", False))
                        mods = ns.modules()
                        searched = True
                        roots = [(m, mods[m]) for m in roots_mod if m in mods]
                        found_roots.update(m for m in roots_mod if m in mods)
                        for p in roots_path:
                            r = ns.resolve(p)
                            if r is None:
                                self._log.info(f"pid {pid}: --path {p} not found")
                            else:
                                found_roots.add(p)
                                roots.append(r)
                        for addr in roots_addr:
                            if vr.type_of(addr) is None or vr.type_name(addr) is None:
                                self._log.info(f"pid {pid}: no object at {addr:#x}")
                                continue
                            found_roots.add(hex(addr))
                            for node in ns.walk_address(addr, depth, self.config.get("instances", False)):
                                yield node.depth, (pid, comm, str(rt.version), node.path, node.type_name,
                                                   format_hints.Hex(node.address), node.value)
                        for path, obj in roots:
                            for node in ns.walk(path, obj, depth, self.config.get("instances", False)):
                                yield node.depth, (pid, comm, str(rt.version), node.path, node.type_name,
                                                   format_hints.Hex(node.address), node.value)
            except Exception as e:  # noqa: BLE001 - one bad process must not end the run
                self._log.warning(f"pid {self._rt.safe_pid(task)}: skipped after {type(e).__name__}: {e}")
        missing = [r for r in [*roots_mod, *roots_path, *map(hex, roots_addr)] if r not in found_roots]
        if searched and missing:
            self._log.warning("not found in any analysed process: " + ", ".join(missing)
                           + " (--module takes sys.modules names; --path is dotted: module.attr.key)")

    def run(self):
        tasks = self._rt.list_procs(self.context, self.config)
        return renderers.TreeGrid(
            [
                ("PID", int), ("Process", str), ("Version", str), ("Path", str), ("Type", str),
                ("Address", format_hints.Hex), ("Value", str),
            ],
            self._generator(tasks),
        )
