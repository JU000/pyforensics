# Third-party material

What in this repository and in the sample package comes from others. Everything not listed here was written for this
project.

## In the repository

| Where | Source | What was taken |
|---|---|---|
| `tools/gen_offsets/offsets.c` | CPython (Python Software Foundation License 2) and, for one struct, libmpdec as shipped with CPython (BSD 2-clause) | Declarations of structs that CPython keeps private to its `.c` files, copied so that `offsetof()` can be applied to them: `pool_header` (`Objects/obmalloc.c`), `PyModuleObject` of 3.8/3.9 (`Objects/moduleobject.c`), the leading members of the `deque`, `StringIO` and `BytesIO` objects, and `PyDecObject` / `mpd_t` (`Modules/_decimal`). All other structs come from the CPython headers at compile time and are not in the repository |
| `plugins/pyforensics/offsets/*.json` | Generated from the CPython headers with `offsets.c` | Numbers only: field offsets and sizes |
| `plugins/pyforensics/opcodes.json` | Generated from the `opcode` module of each CPython version (`tools/gen_opcodes.py`) | Numbers and names only |
| `plugins/pyforensics/debug_offsets.py` | CPython, `pycore_runtime.h` / `pycore_debug_offsets.h` | The order of the fields of `_Py_DebugOffsets` |

`marshal_fmt.py`, `lines.py`, `pymalloc.py`, `mallocobj.py` and `winheap.py` are our own code for data formats defined by
CPython, glibc and Windows.

## Used but not included

- **Volatility 3** (Volatility Software License). The plugins run inside it.
- **The plugins of the DFRWS 2025 paper** (AGPL-3.0). We ran them once for a comparison; their output is in
  `results/DF_*.out`. No code was copied.
- **dwarf2json**, to make the Linux kernel symbols of the sample package.
- **Python packages in the lab machines**: Flask, Django, aiohttp, FastAPI, uvicorn, requests, Jupyter Server, ipykernel,
  AutoGen, PyInstaller and their dependencies. The setup scripts install them from PyPI.

## In the sample package

- `symbols/linux/…json.xz`: made with dwarf2json from Ubuntu's debug symbols for kernel 6.8.0-147-generic.
- `symbols/windows/…json.xz`: made by Volatility from Microsoft's public symbols for `ntkrnlmp.pdb`.
- The memory images contain the software that was running, under its own licences: Ubuntu 24.04, Windows 10, CPython and
  the packages above.

## Notices for the copied declarations

CPython: Copyright (c) 2001-2024 Python Software Foundation; All Rights Reserved. Licensed under the Python Software
Foundation License Version 2 (https://docs.python.org/3/license.html).

libmpdec:

```
Copyright (c) 2008-2020 Stefan Krah. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:

1. Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
SUCH DAMAGE.
```
