# Case I (harmless): a collector that runs under a copy of the interpreter with another name. It loads its helper module,
# takes the module out of sys.modules and deletes its own files, then keeps building an upload that is never sent.
import os
import sys
import time

import _syncjob

job = _syncjob.Job("@@C2@@", "@@TAG@@")
del sys.modules["_syncjob"]
for path in (__file__, _syncjob.__file__, sys.executable if "@@DELEXE@@" == "yes" else ""):
    if path:
        os.unlink(path)
job.run(time.sleep)
