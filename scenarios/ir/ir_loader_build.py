"""Case B: build the layered loader with the interpreter that will run it (marshal is version-specific).

usage: python3.10 ir_loader_build.py <stage2.py> <stage3.py> <stage3 filename> <out launcher.py>
Stage 3 source is compiled under <stage3 filename> and marshalled into stage 2 as a bytes literal;
stage 2 is compiled as "<string>", marshalled, then zlib -> bz2 -> base85 into the launcher.
"""

import base64
import bz2
import marshal
import sys
import zlib

s2_src, s3_src, s3_name, out = sys.argv[1:5]
s3 = marshal.dumps(compile(open(s3_src).read(), s3_name, "exec"))
s2 = open(s2_src).read().replace("@@S3@@", repr(s3))
blob = base64.b85encode(bz2.compress(zlib.compress(marshal.dumps(compile(s2, "<string>", "exec"))))).decode()
with open(out, "w") as f:
    f.write('"""Package index update helper."""\n'
            "import base64, bz2, marshal, os, zlib\n"
            f"_B = {blob!r}\n"
            "try:\n    os.unlink(__file__)\nexcept OSError:\n    pass\n"
            "exec(marshal.loads(zlib.decompress(bz2.decompress(base64.b85decode(_B)))))\n")
print(f"stage3 {len(s3)} B, launcher blob {len(blob)} chars")
