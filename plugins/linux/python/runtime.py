"""linux.python.runtime - locate CPython runtimes per process.

For each process: find the interpreter image (python / libpython by name, any other ELF
file by the ``_PyRuntime`` symbol it defines), locate
``_PyRuntime`` via the ``_Py_DebugOffsets`` cookie (3.13+), report version,
build flavour, interpreters and threads (PyThreadState -> Linux TID).
Other linux.python.* plugins call ``PythonRuntime.find_runtimes()``.
"""

import logging
from typing import Iterator, List, Optional, Tuple

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux import pslist
from volatility3.plugins.pyforensics import filecache_linux, memory, runtime


class PythonRuntime(interfaces.plugins.PluginInterface):
    """Locates CPython runtimes (_PyRuntime, version, interpreters, threads) in each process."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 1, 0)
    PLATFORM = "linux"
    _dentries: Optional[filecache_linux.DentryCache] = None  # directories read by --verify
    _found = 0  # processes with a CPython runtime in the current pass (for the "none found" hint)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *cls.os_requirements(with_runtime=False),
            requirements.BooleanRequirement(
                name="scan-all",
                description="Scan every writable mapping (3.13+ interpreters whose file name and symbols do not show them)",
                default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="threads", description="One row per Python thread", default=False, optional=True
            ),
        ]

    # ---- OS adapter (windows.python.runtime overrides these) ------------
    @classmethod
    def os_requirements(cls, with_runtime: bool = True) -> List[interfaces.configuration.RequirementInterface]:
        """Kernel, process list, this runtime plugin and ``--pid``: the requirements every
        python.* plugin of this OS shares."""
        reqs = [
            requirements.ModuleRequirement(name="kernel", description="Linux kernel", architectures=["Intel64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(4, 0, 0)),
        ]
        if with_runtime:
            reqs.append(requirements.VersionRequirement(name="pyruntime", component=cls, version=(0, 1, 0)))
        reqs.append(requirements.ListRequirement(
            name="pid", description="Filter on specific process IDs", element_type=int, optional=True))
        return reqs

    @classmethod
    def list_procs(cls, context, config):
        cls._dentries = None
        runtime.reset_shared_symbols()  # symbol caches belong to one memory image
        filter_func = pslist.PsList.create_pid_filter(config.get("pid", None))
        return pslist.PsList.list_tasks(context, config["kernel"], filter_func=filter_func)

    @staticmethod
    def proc_pid(task) -> int:
        return int(task.pid)

    @classmethod
    def iter_procs(cls, plugin, tasks, scan_hint: bool = True):
        """Yield the processes to analyse, reporting progress the way Volatility's own
        scanners do (``Progress: NN.NN  Analysing PID n``), and say so when none of them
        runs CPython (an empty table is otherwise indistinguishable from "nothing found")."""
        tasks = list(tasks)
        cls._found = 0
        total = len(tasks) or 1
        for i, task in enumerate(tasks):
            plugin._progress_callback(100.0 * i / total, f"Analysing PID {cls.safe_pid(task)}")
            yield task
        plugin._progress_callback(100.0, "Analysis finished")
        if tasks and cls._found == 0:
            os_name = type(plugin).__module__.split(".")[-3]  # volatility3.plugins.<os>.python.<name>
            hint = (f" (for 3.13+ interpreters it did not recognise: {os_name}.python.runtime --scan-all)"
                    if scan_hint else "")
            plugin._log.warning(f"No CPython runtime found in {len(tasks)} selected process(es){hint}")

    @classmethod
    def safe_pid(cls, task) -> str:
        """PID for log messages; never raises (the process may be the broken one)."""
        try:
            return str(cls.proc_pid(task))
        except Exception:  # noqa: BLE001
            return "?"

    @staticmethod
    def proc_name(task) -> str:
        return utility.array_to_string(task.comm)

    # ---- reusable API -------------------------------------------------
    @classmethod
    def task_mappings(cls, context, task) -> List[runtime.Mapping]:
        out = []
        if not task.mm:
            return out
        try:
            for vma in task.mm.get_vma_iter():
                try:
                    path = vma.get_name(context, task)
                    prot = vma.get_protection()
                    out.append(runtime.Mapping(int(vma.vm_start), int(vma.vm_end), path, "w" in prot))
                except Exception:  # noqa: BLE001 - smeared VMA, skip
                    continue
        except Exception:  # noqa: BLE001 - unreadable mm / maple tree: keep what was read
            pass
        return out

    @classmethod
    def native_heaps(cls, context, task, layer_name: str, mem) -> None:
        """C heaps the OS adapter parses itself. None on Linux: glibc arenas are found from
        the mappings (``mallocobj``); the Windows adapter returns the NT heaps."""
        return None

    @classmethod
    def file_reader(cls, plugin, task):
        """Object whose ``read(path)`` returns the file as the OS file cache holds it
        (``filecheck.CachedFile``), seen from this process."""
        if cls._dentries is None:
            cls._dentries = filecache_linux.DentryCache()
        return filecache_linux.ProcessFiles(task, cls._dentries)

    @classmethod
    def find_runtimes(
        cls, context, task, scan_all: bool = False
    ) -> Tuple[Optional[str], List[runtime.RuntimeInfo]]:
        """Return ``(process_layer_name, runtimes)`` for one task."""
        try:
            layer_name = task.add_process_layer()
        except Exception:  # noqa: BLE001
            return None, []
        if layer_name is None:
            return None, []
        mappings = cls.task_mappings(context, task)
        mem = memory.Mem(memory.VolLayerReader(context, layer_name))
        runtimes = []
        if scan_all or any(runtime.is_python_image(m.path) for m in mappings):
            runtimes = runtime.locate_runtimes(mem, mappings, scan_all=scan_all, platform=cls.PLATFORM)
        if not any(runtime.is_consistent(mem, rt) for rt in runtimes):  # renamed, or a misleading name
            runtimes = runtime.runtime_by_content(mem, mappings, cls.PLATFORM) or runtimes
        cls.resolve_tids(task, runtimes)
        if runtimes:
            cls._found += 1
        return layer_name, runtimes

    @staticmethod
    def thread_fsbases(task) -> dict:
        """{fsbase: TID} for every thread of the process. On x86-64 glibc the fs base
        of a thread is its ``struct pthread`` == ``pthread_self()`` == PyThreadState.thread_id."""
        out = {}
        try:
            for thread in [task, *task.get_threads()]:  # get_threads() omits the group leader
                try:
                    out[int(thread.thread.fsbase)] = int(thread.pid)
                except Exception:  # noqa: BLE001
                    continue
        except Exception:  # noqa: BLE001
            pass
        return out

    @classmethod
    def resolve_tids(cls, task, runtimes: List[runtime.RuntimeInfo]) -> None:
        """Fill missing native TIDs (<=3.10) from fsbase and flag kernel/Python disagreement."""
        fsmap = None
        for rt in runtimes:
            for interp in rt.interpreters:
                for th in interp.threads:
                    if fsmap is None:
                        fsmap = cls.thread_fsbases(task)
                    kernel_tid = fsmap.get(th.thread_id) if th.thread_id else None
                    if th.native_thread_id is None:
                        th.native_thread_id = kernel_tid
                        th.tid_source = "fsbase" if kernel_tid is not None else "unresolved"
                    elif kernel_tid is not None and kernel_tid != th.native_thread_id:
                        th.tid_source = f"MISMATCH(kernel={kernel_tid})"
                    else:
                        th.tid_source = "tstate" + ("+fsbase" if kernel_tid is not None else "")

    # ---- plugin -------------------------------------------------------
    @property
    def _log(self) -> logging.Logger:
        """Logger of the running plugin's module, so windows.python.* messages carry its name."""
        return logging.getLogger(type(self).__module__)

    def _generator(self, tasks) -> Iterator[Tuple[int, tuple]]:
        scan_all = self.config.get("scan-all", False)
        per_thread = self.config.get("threads", False)
        for task in self.iter_procs(self, tasks, scan_hint=not self.config.get("scan-all", False)):
            try:
                pid = self.proc_pid(task)
                comm = self.proc_name(task)
                _, runtimes = self.find_runtimes(self.context, task, scan_all)
                for rt in runtimes:
                    version = str(rt.version) if rt.version else "?"
                    build = "free-threaded" if rt.free_threaded else "default"
                    addr = format_hints.Hex(rt.address) if rt.address else renderers.NotAvailableValue()
                    if not rt.interpreters:
                        yield 0, (pid, comm, version, build, rt.method, addr, rt.image or "",
                                  renderers.NotAvailableValue(), renderers.NotAvailableValue(),
                                  renderers.NotAvailableValue(), renderers.NotAvailableValue(), rt.note)
                        continue
                    for interp in rt.interpreters:
                        note = rt.note + (" thread list truncated" if interp.truncated else "")
                        sources = sorted({getattr(t, "tid_source", "") for t in interp.threads} - {""})
                        if sources:
                            note = (note + "; " if note else "") + "tid:" + "/".join(sources)
                        if per_thread:
                            for th in interp.threads:
                                th_note = rt.note + ("; " if rt.note else "") + "tid:" + getattr(th, "tid_source", "?")
                                yield 0, (pid, comm, version, build, rt.method, addr, rt.image or "",
                                          interp.id if interp.id is not None else -1,
                                          format_hints.Hex(th.address), 1,
                                          str(th.native_thread_id) if th.native_thread_id is not None else "?",
                                          th_note)
                        else:
                            tids = ",".join(
                                str(t.native_thread_id) if t.native_thread_id is not None else "?"
                                for t in interp.threads
                            )
                            yield 0, (pid, comm, version, build, rt.method, addr, rt.image or "",
                                      interp.id if interp.id is not None else -1,
                                      format_hints.Hex(interp.address), len(interp.threads), tids, note)
            except Exception as e:  # noqa: BLE001 - one bad process must not end the run
                self._log.warning(f"pid {self.safe_pid(task)}: skipped after {type(e).__name__}: {e}")

    def run(self):
        tasks = self.list_procs(self.context, self.config)
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("Version", str),
                ("Build", str),
                ("Method", str),
                ("PyRuntime", format_hints.Hex),
                ("Image", str),
                ("InterpID", int),
                ("Interp", format_hints.Hex),
                ("Threads", int),
                ("NativeTIDs", str),
                ("Note", str),
            ],
            self._generator(tasks),
        )
