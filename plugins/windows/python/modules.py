"""windows.python.modules - the linux.python.modules analysis on Windows processes.

Same core and output; the OS adapter (``windows.python.runtime.PythonRuntime``) supplies
the process list, VAD mappings, ``_PyRuntime`` (debug offsets / DLL exports), the Windows
x64 offset tables and thread IDs.
"""

from volatility3.plugins.linux.python import modules as linux_modules
from volatility3.plugins.windows.python import runtime as runtime_plugin


class Modules(linux_modules.Modules):
    __doc__ = linux_modules.Modules.__doc__

    _required_framework_version = (2, 0, 0)
    _version = (0, 4, 0)
    _rt = runtime_plugin.PythonRuntime
