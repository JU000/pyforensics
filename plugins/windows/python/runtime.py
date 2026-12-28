"""windows.python.runtime - locate CPython runtimes per Windows process.

Same output and core as ``linux.python.runtime``; the OS adapter differs:

* mappings come from the VAD tree (an image VAD covers the whole DLL, copy-on-write);
* ``_PyRuntime``: the ``_Py_DebugOffsets`` cookie (3.13+) or the export directory of
  ``pythonXY.dll`` (3.8-3.12; ``_PyRuntime`` and ``Py_Version`` are ``PyAPI_DATA``);
  a DLL with another name, or in private memory, is recognised by its content;
* offsets: the Windows x64 (LLP64) tables, ``PyThreadState.thread_id`` is 4 bytes;
* threads: ``PyThreadState.thread_id`` is ``GetCurrentThreadId()``, i.e. the TID itself,
  cross-checked against the process's ``_ETHREAD`` list (``Cid.UniqueThread``).
"""

import logging
from typing import Dict, List, Optional, Tuple

from volatility3.framework import constants, interfaces
from volatility3.framework.configuration import requirements
from volatility3.plugins.linux.python import runtime as linux_runtime
from volatility3.plugins.pyforensics import filecache_win, memory, pesym, runtime, version, winheap
from volatility3.plugins.windows import pslist, vadinfo
from volatility3.plugins.windows import filescan  # after pslist: poolscanner has a circular import

vollog = logging.getLogger(__name__)


class PythonRuntime(linux_runtime.PythonRuntime):
    """Locates CPython runtimes (_PyRuntime, version, interpreters, threads) in each process."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 1, 0)
    PLATFORM = "windows"
    _protect_cache: Dict[Tuple[str, str], list] = {}

    # ---- OS adapter -----------------------------------------------------
    @classmethod
    def os_requirements(cls, with_runtime: bool = True) -> List[interfaces.configuration.RequirementInterface]:
        reqs = [
            requirements.ModuleRequirement(name="kernel", description="Windows kernel", architectures=["Intel64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(3, 0, 0)),
            requirements.VersionRequirement(name="filescan", component=filescan.FileScan, version=(2, 0, 0)),
            requirements.VersionRequirement(name="vadinfo", component=vadinfo.VadInfo, version=(2, 0, 0)),
        ]
        if with_runtime:
            reqs.append(requirements.VersionRequirement(name="pyruntime", component=cls, version=(0, 1, 0)))
        reqs.append(requirements.ListRequirement(
            name="pid", description="Filter on specific process IDs", element_type=int, optional=True))
        return reqs

    _all_procs: list = []  # every process of the image, for _register_sources
    _maps_cache: Dict[int, List[runtime.Mapping]] = {}
    _registered: set = set()
    _files: Optional[filecache_win.FileIndex] = None  # _FILE_OBJECT index for --verify

    @classmethod
    def list_procs(cls, context, config):
        cls._all_procs = list(pslist.PsList.list_processes(context, config["kernel"]))
        cls._files = None
        cls._maps_cache, cls._registered, cls._protect_cache = {}, set(), {}
        runtime.reset_shared_symbols()
        keep = pslist.PsList.create_pid_filter(config.get("pid", None))
        return [p for p in cls._all_procs if not keep(p)]

    @classmethod
    def _register_sources(cls, context, path: str, base: int) -> None:
        """Export readers of every process that maps the DLL ``path`` at ``base``.

        A DLL's pages are shared, but a process's page tables only resolve the pages it
        touched (untouched ones are prototype PTEs, not translated). The export directory
        of e.g. python313.dll spans several pages, so one process rarely has all of it;
        the union over the processes that load the DLL usually does (runtime._SYMBOL_SOURCES).
        """
        if (path, base) in cls._registered:
            return
        cls._registered.add((path, base))
        for other in cls._all_procs:
            try:
                if not any(m.path == path and m.start == base for m in cls.task_mappings(context, other)):
                    continue
                layer = other.add_process_layer()
                mem = memory.Mem(memory.VolLayerReader(context, layer))
                runtime.add_symbol_source(path, base, pesym.PeImage(mem, base))
            except Exception:  # noqa: BLE001
                continue

    @classmethod
    def file_reader(cls, plugin, proc) -> filecache_win.FileIndex:
        if cls._files is None:
            kernel = plugin.config["kernel"]
            cls._files = filecache_win.FileIndex(
                plugin.context, plugin.context.modules[kernel].layer_name,
                lambda: filescan.FileScan.scan_files(plugin.context, kernel))
        return cls._files

    @staticmethod
    def proc_pid(proc) -> int:
        return int(proc.UniqueProcessId)

    @staticmethod
    def proc_name(proc) -> str:
        try:
            return proc.ImageFileName.cast("string", max_length=proc.ImageFileName.vol.count, errors="replace")
        except Exception:  # noqa: BLE001
            return "?"

    @staticmethod
    def _symtab(proc) -> str:
        return proc.vol.type_name.split(constants.BANG)[0]

    @classmethod
    def _protect_values(cls, context, proc) -> Optional[list]:
        key = (proc.vol.layer_name, cls._symtab(proc))
        if key not in cls._protect_cache:
            try:
                cls._protect_cache[key] = list(vadinfo.VadInfo.protect_values(context, *key))
            except Exception:  # noqa: BLE001
                cls._protect_cache[key] = None
        return cls._protect_cache[key]

    @classmethod
    def task_mappings(cls, context, proc) -> List[runtime.Mapping]:
        key = proc.vol.offset
        if key not in cls._maps_cache:
            cls._maps_cache[key] = cls._vad_mappings(context, proc)
        return list(cls._maps_cache[key])

    @classmethod
    def _vad_mappings(cls, context, proc) -> List[runtime.Mapping]:
        out = []
        protect = cls._protect_values(context, proc)
        try:
            vads = list(proc.get_vad_root().traverse())
        except Exception:  # noqa: BLE001 - smeared VAD tree
            return out
        for vad in vads:
            try:
                start, end = int(vad.get_start()), int(vad.get_end()) + 1
                name = vad.get_file_name()
                path = name if isinstance(name, str) and name else None
                prot = vad.get_protection(protect, vadinfo.winnt_protections) if protect else ""
                # READWRITE / WRITECOPY / EXECUTE_READWRITE / EXECUTE_WRITECOPY (image VADs)
                out.append(runtime.Mapping(start, end, path, "WRITE" in prot))
            except Exception:  # noqa: BLE001
                continue
        out.sort(key=lambda m: m.start)
        return out

    @classmethod
    def find_runtimes(cls, context, proc, scan_all: bool = False):
        try:
            layer_name = proc.add_process_layer()
        except Exception:  # noqa: BLE001 - exited / smeared process
            return None, []
        if layer_name is None:
            return None, []
        mappings = cls.task_mappings(context, proc)
        named = any(runtime.is_python_image(m.path) for m in mappings)
        if cls._is_wow64(proc):
            cls._found += named
            return layer_name, cls._wow64_runtimes(mappings)
        for m in mappings:
            if m.path and m.path.lower().endswith(".dll") and runtime.is_python_image(m.path):
                cls._register_sources(context, m.path, min(x.start for x in mappings if x.path == m.path))
        mem = memory.Mem(memory.VolLayerReader(context, layer_name))
        runtimes = []
        if scan_all or named:
            runtimes = runtime.locate_runtimes(mem, mappings, scan_all=scan_all, platform=cls.PLATFORM)
        if not any(runtime.is_consistent(mem, rt) for rt in runtimes):  # renamed, or a misleading name
            runtimes = runtime.runtime_by_content(
                mem, mappings, cls.PLATFORM, lambda path, base: cls._register_sources(context, path, base)) or runtimes
        cls.resolve_tids(proc, runtimes)
        if runtimes:
            cls._found += 1
        return layer_name, runtimes

    @staticmethod
    def _is_wow64(proc) -> bool:
        try:
            return bool(proc.get_is_wow64())
        except Exception:  # noqa: BLE001
            return False

    @staticmethod
    def _wow64_runtimes(mappings) -> List[runtime.RuntimeInfo]:
        """A 32-bit interpreter: reported, but not analysed (the bundled tables and the
        object walkers are for 64-bit layouts), so ``offsets`` stays None."""
        out, seen = [], set()
        for m in mappings:
            if not runtime.is_python_image(m.path) or not m.path.lower().endswith(".dll"):
                continue
            key = m.path.lower()
            if key in seen:
                continue
            seen.add(key)
            out.append(runtime.RuntimeInfo(
                address=None, version=version.version_from_image_path(m.path),
                free_threaded=version.free_threaded_from_image_path(m.path), method="image_name",
                image=m.path, note="32-bit (WoW64) process: not supported"))
        return out

    @classmethod
    def native_heaps(cls, context, proc, layer_name: str, mem) -> Optional[List[winheap.NtHeap]]:
        """The process's NT heaps (``_PEB.ProcessHeaps``), with layouts from the kernel symbol
        table. Segment heaps and unreadable heaps are left out."""
        out: List[winheap.NtHeap] = []
        st = cls._symtab(proc) + constants.BANG
        try:
            ss = context.symbol_space
            heap_t, seg_t, entry_t = (ss.get_type(st + n) for n in ("_HEAP", "_HEAP_SEGMENT", "_HEAP_ENTRY"))
            valloc_size = ss.get_type(st + "_HEAP_VIRTUAL_ALLOC_ENTRY").size
            hm, sm, em = heap_t.vol.members, seg_t.vol.members, entry_t.vol.members
            entry = winheap.EntryLayout(em["Size"][0], em["Flags"][0], em["SmallTagIndex"][0],
                                        em["UnusedBytes"][0], entry_t.size)
            peb = proc.get_peb()
            count, array = int(peb.NumberOfHeaps), int(peb.ProcessHeaps)
        except Exception as e:  # noqa: BLE001 - no PEB / no heap types in this symbol table
            vollog.debug(f"pid {cls.safe_pid(proc)}: no NT heap list ({type(e).__name__}: {e})")
            return out
        for i in range(min(count, 256)):
            base = mem.u64(array + 8 * i)
            if not base or mem.u32(base + hm["Signature"][0]) != winheap.NT_HEAP_SIGNATURE:
                continue  # unreadable, or a segment heap
            enc_mask = mem.u32(base + hm["EncodeFlagMask"][0])
            encoding = mem.read(base + hm["Encoding"][0], entry.length) if enc_mask else bytes(entry.length)
            if encoding is None:
                continue
            segs, ranges = [], []
            for seg in cls._list(mem, base + hm["SegmentList"][0], sm["SegmentListEntry"][0]):
                first, last = mem.u64(seg + sm["FirstEntry"][0]), mem.u64(seg + sm["LastValidEntry"][0])
                if first and last and seg <= first < last and last - seg <= 1 << 36:
                    segs.append((first, last))
                    ranges.append((seg, last))
            vblocks = [b + valloc_size for b in cls._list(mem, base + hm["VirtualAllocdBlocks"][0], 0)]
            out.append(winheap.NtHeap(base, encoding, segs, ranges, vblocks, entry))
        return out

    @staticmethod
    def _list(mem, head: int, link_offset: int, limit: int = 4096) -> List[int]:
        """Containing-record addresses of a ``LIST_ENTRY`` list (Flink chain, cycle-safe)."""
        out, seen, cur = [], set(), mem.u64(head)
        while cur and cur != head and cur not in seen and len(out) < limit:
            seen.add(cur)
            out.append(cur - link_offset)
            cur = mem.u64(cur)
        return out

    @classmethod
    def os_tids(cls, proc) -> set:
        out = set()
        try:
            seen = set()
            for th in proc.ThreadListHead.to_list(f"{cls._symtab(proc)}{constants.BANG}_ETHREAD", "ThreadListEntry"):
                if th.vol.offset in seen:
                    break
                seen.add(th.vol.offset)
                try:
                    out.add(int(th.Cid.UniqueThread))
                except Exception:  # noqa: BLE001
                    continue
        except Exception:  # noqa: BLE001
            pass
        return out

    @classmethod
    def resolve_tids(cls, proc, runtimes: List[runtime.RuntimeInfo]) -> None:
        """``thread_id`` is the Windows TID (``PyThread_get_thread_ident`` = ``GetCurrentThreadId``);
        3.11+ also stores it as ``native_thread_id``. Both are checked against ``_ETHREAD``."""
        tids = None
        for rt in runtimes:
            for interp in rt.interpreters:
                for th in interp.threads:
                    if tids is None:
                        tids = cls.os_tids(proc)
                    if th.native_thread_id is None:
                        th.native_thread_id = th.thread_id
                        src = "thread_id"
                    else:
                        src = "tstate"
                        if th.thread_id is not None and th.thread_id != th.native_thread_id:
                            src = f"MISMATCH(thread_id={th.thread_id})"
                    if th.native_thread_id in tids:
                        src += "+ethread"
                    elif tids:
                        src += "(not in _ETHREAD list)"
                    th.tid_source = src
