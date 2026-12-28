"""windows.python.freed - the linux.python.freed analysis on Windows processes.

Same core and output; the OS adapter (``windows.python.runtime.PythonRuntime``) supplies
the process list, VAD mappings, ``_PyRuntime`` (debug offsets / DLL exports), the Windows
x64 offset tables and thread IDs.
"""

from volatility3.plugins.linux.python import freed as linux_freed
from volatility3.plugins.windows.python import runtime as runtime_plugin


class Freed(linux_freed.Freed):
    __doc__ = linux_freed.Freed.__doc__

    _required_framework_version = (2, 0, 0)
    _version = (0, 4, 0)
    _rt = runtime_plugin.PythonRuntime
