"""Print the operand table of the running interpreter's bytecode as JSON (one minor version).

Run with every supported CPython (3.8+); merge the outputs into
plugins/pyforensics/offsets/opcodes.json with --merge. Used by python.code to keep partial
(freed) code objects disassemblable: which instructions index co_consts / co_names, and
how their operand maps to the index (dis: LOAD_GLOBAL arg >> 1 from 3.11, LOAD_ATTR
arg >> 1 and LOAD_SUPER_ATTR arg >> 2 from 3.12). ``python.modules --verify`` uses the
instrumented opcodes (3.12+): while ``sys.settrace`` / ``sys.monitoring`` watch a code object,
its bytecode holds INSTRUMENTED_X instead of X, or an opaque one that hides the original.

usage: python3.X gen_opcodes.py > 3.X.json
       python gen_opcodes.py --merge OUT.json 3.8.json 3.9.json ...
"""

import json
import sys


def table() -> dict:
    import opcode

    ver = sys.version_info[:2]
    shift = {}
    if ver >= (3, 11):
        shift["LOAD_GLOBAL"] = 1
    if ver >= (3, 12):
        shift["LOAD_ATTR"] = 1
        shift["LOAD_SUPER_ATTR"] = 2
    names = {opcode.opname[o]: o for o in opcode.hasname}
    ops = dict(opcode.opmap)
    try:
        import _opcode_metadata  # 3.13+

        ops.update(_opcode_metadata.opmap)
    except ImportError:
        pass
    ops.update({n: i for i, n in enumerate(opcode.opname) if n.startswith("INSTRUMENTED_")})
    prefix = "INSTRUMENTED_"
    instrumented = {n: o for n, o in ops.items() if n.startswith(prefix)}
    return {
        "version": f"{ver[0]}.{ver[1]}",
        "extended_arg": opcode.opmap["EXTENDED_ARG"],
        "hasconst": sorted(opcode.hasconst),
        "hasname": sorted(opcode.hasname),
        "name_shift": {str(names[n]): s for n, s in shift.items() if n in names},
        "instrumented": {str(o): ops[n[len(prefix):]] for n, o in sorted(instrumented.items(), key=lambda x: x[1])
                         if n[len(prefix):] in ops},
        "opaque": sorted(o for n, o in list(instrumented.items()) + [("ENTER_EXECUTOR", ops.get("ENTER_EXECUTOR"))]
                         if o is not None and n[len(prefix):] not in ops),
    }


if __name__ == "__main__":
    if sys.argv[1:2] == ["--merge"]:
        out = {}
        for f in sys.argv[3:]:
            with open(f, encoding="utf-8-sig") as fh:
                t = json.load(fh)
            out[t.pop("version")] = t
        rows = sorted(out.items(), key=lambda kv: tuple(map(int, kv[0].split("."))))
        with open(sys.argv[2], "w", encoding="utf-8") as fh:
            fh.write("{\n" + ",\n".join(f" {json.dumps(v)}: {json.dumps(t)}" for v, t in rows) + "\n}\n")
    else:
        print(json.dumps(table()))
