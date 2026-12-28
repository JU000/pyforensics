"""linux.python.freed - recover CPython objects from freed pymalloc blocks.

For each Python process (pymalloc builds; free-threaded/mimalloc builds are skipped)
every pymalloc pool is located by header validation, and every free, never-reused
(virgin) or dead free-list block whose ``ob_type`` still points at a type object is
reported with a decoded preview (str, bytes, int, float, tuple/list first item,
code/function names, dict size, user class name).

Objects larger than 512 bytes are not pymalloc blocks but glibc malloc chunks; long
``str``/``bytes`` (source text, model replies, documents) are recovered there too,
live by type pointer and freed by structure (``pyforensics.mallocobj``). The Heap
column says which allocator held the object; ``--no-malloc`` skips this part. Values longer
than ``--max-text`` (default 2048; 0 = whole) end in ``…``.
``malloc/largebin`` marks a chunk whose first header words glibc overwrote (length taken
from the terminator / chunk size; bytes only if the content is text), ``malloc/coalesced``
an object found inside a larger free chunk it was merged into. ``malloc/raw`` rows (Type
``text``) are printable runs of 128 characters or more in free chunks without an object
header: ``bytearray`` / ``io.StringIO`` buffers, or strings whose header was overwritten.
They are listed last per chunk and say nothing about which object owned them; use
``--type str bytes`` to leave them out.

On Windows (``windows.python.freed``) large objects live in the NT heap instead
(``pyforensics.winheap``): ``ntheap`` for back-end blocks (headers decoded with the heap
key and checksummed; freed objects by structure), ``ntheap/coalesced`` for an object merged
into a preceding free block, ``ntheap/lfh`` for low-fragmentation-heap blocks (a freed LFH
block keeps its type pointer), ``ntheap/virtual`` for live ``VirtualAlloc``'d blocks and
``ntheap/raw`` for text without a header.
"""

import logging
from typing import Iterator, List, Tuple

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux.python import runtime as runtime_plugin
from volatility3.plugins.pyforensics import freed, mallocobj, memory, pymalloc, values, winheap


class Freed(interfaces.plugins.PluginInterface):
    """Recovers objects left in freed pymalloc blocks of CPython processes."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 4, 0)
    _rt = runtime_plugin.PythonRuntime  # OS adapter: windows.python.* subclasses swap it

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *cls._rt.os_requirements(),
            requirements.ListRequirement(
                name="type", description="Only these type names (e.g. str bytes code; text = headerless text)", element_type=str,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="include-live", description="Also list live objects (for diffing)", default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="no-malloc", description="Skip large (> 512 B) str/bytes in the C heap (glibc malloc, Windows NT heap)",
                default=False, optional=True,
            ),
            requirements.IntRequirement(
                name="max-text", description="Characters / bytes shown per large str, bytes or text in the C heap "
                "(default 2048; 0 = whole value)", default=mallocobj.MAX_SHOWN, optional=True,
            ),
            requirements.BooleanRequirement(
                name="builtin-only", description="Only built-in types", default=False, optional=True
            ),
        ]

    @property
    def _log(self) -> logging.Logger:
        """Logger of the running plugin's module, so windows.python.* messages carry its name."""
        return logging.getLogger(type(self).__module__)

    def _generator(self, tasks) -> Iterator[Tuple[int, tuple]]:
        types = set(self.config.get("type") or []) or None
        states = {"free", "virgin", "dead"} | ({"live"} if self.config.get("include-live") else set())
        limit = values.text_limit(self.config.get("max-text", mallocobj.MAX_SHOWN))
        builtin_only = self.config.get("builtin-only", False)
        for task in self._rt.iter_procs(self, tasks):
            try:
                layer_name, runtimes = self._rt.find_runtimes(self.context, task)
                runtimes = [rt for rt in runtimes if rt.offsets is not None]
                if not runtimes:
                    continue
                pid = self._rt.proc_pid(task)
                comm = self._rt.proc_name(task)
                mem = memory.Mem(memory.VolLayerReader(self.context, layer_name))
                mappings = self._rt.task_mappings(self.context, task)
                ranges = pymalloc.anon_writable_ranges(mappings)
                heaps = None if self.config.get("no-malloc", False) else \
                    self._rt.native_heaps(self.context, task, layer_name, mem)
                for rt in runtimes:
                    if rt.free_threaded:
                        self._log.warning(f"pid {pid}: free-threaded build not supported by python.freed (supported: python.runtime, python.remotedebug)")
                        continue
                    for obj in freed.scan(mem, rt, ranges, states=states, types=types):
                        if builtin_only and not obj.builtin:
                            continue
                        yield 0, (pid, comm, str(rt.version), format_hints.Hex(obj.address), obj.state,
                                  "pymalloc", obj.size_class, obj.type_name, obj.preview)
                    if self.config.get("no-malloc", False):
                        continue
                    if heaps is None:
                        large = mallocobj.scan(mem, rt, mappings, ranges, states=states, types=types, limit=limit)
                    else:
                        large = winheap.scan(mem, rt, heaps, ranges, states=states, types=types, limit=limit)
                    for obj in large:
                        yield 0, (pid, comm, str(rt.version), format_hints.Hex(obj.address), obj.state,
                                  mallocobj.heap_label(obj), obj.chunk_size, obj.type_name, obj.preview)
            except Exception as e:  # noqa: BLE001 - one bad process must not end the run
                self._log.warning(f"pid {self._rt.safe_pid(task)}: skipped after {type(e).__name__}: {e}")

    def run(self):
        tasks = self._rt.list_procs(self.context, self.config)
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("Version", str),
                ("Address", format_hints.Hex),
                ("State", str),
                ("Heap", str),
                ("SizeClass", int),
                ("Type", str),
                ("Preview", str),
            ],
            self._generator(tasks),
        )
