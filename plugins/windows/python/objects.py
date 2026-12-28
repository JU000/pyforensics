"""windows.python.objects - the linux.python.objects analysis on Windows processes.

Same core and output; the OS adapter (``windows.python.runtime.PythonRuntime``) supplies
the process list, VAD mappings, ``_PyRuntime`` (debug offsets / DLL exports), the Windows
x64 offset tables and thread IDs.
"""

from volatility3.plugins.linux.python import objects as linux_objects
from volatility3.plugins.windows.python import runtime as runtime_plugin


class Objects(linux_objects.Objects):
    __doc__ = linux_objects.Objects.__doc__

    _required_framework_version = (2, 0, 0)
    _version = (0, 3, 0)
    _rt = runtime_plugin.PythonRuntime
