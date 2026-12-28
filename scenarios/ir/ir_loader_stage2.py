# Case B stage 2 (compiled as "<string>", marshalled, zlib + bz2 compressed, base85 encoded into
# the launcher). Holds stage 3 as a marshal blob, loads it into a module object that is never
# registered in sys.modules, and hands control to its beacon loop.
import marshal
import types

_S3 = @@S3@@
_mod = types.ModuleType("_sysconfigdata_cache")
exec(marshal.loads(_S3), _mod.__dict__)
_mod.beacon()
