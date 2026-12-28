"""windows.python.stack - the linux.python.stack analysis on Windows processes.

Same core and output; the OS adapter (``windows.python.runtime.PythonRuntime``) supplies
the process list, VAD mappings, ``_PyRuntime`` (debug offsets / DLL exports), the Windows
x64 offset tables and thread IDs.
"""

from volatility3.plugins.linux.python import stack as linux_stack
from volatility3.plugins.windows.python import runtime as runtime_plugin


class Stack(linux_stack.Stack):
    __doc__ = linux_stack.Stack.__doc__

    _required_framework_version = (2, 0, 0)
    _version = (0, 3, 1)
    _rt = runtime_plugin.PythonRuntime
