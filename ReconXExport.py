# Ghidra headless post-script (Jython 2.7 / PyGhidra compatible).
# Exports functions, call relationships and decompiled C for ReconX.
# Usage (done automatically by ReconX):
#   analyzeHeadless <projDir> <projName> -import <file> -scriptPath <thisDir> -postScript ReconXExport.py <out.json> <maxDecompile>
# @category ReconX
import json

from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

args = getScriptArgs()
out_path = args[0]
max_decompile = int(args[1]) if len(args) > 1 else 60

program = currentProgram
fm = program.getFunctionManager()
monitor = ConsoleTaskMonitor()
decomp = DecompInterface()
decomp.openProgram(program)

DANGEROUS = set(["strcpy", "strcat", "sprintf", "vsprintf", "gets", "scanf", "sscanf", "memcpy", "system",
                 "popen", "execve", "WinExec", "lstrcpyA", "lstrcpyW", "CreateProcessA", "CreateProcessW"])

functions = []
for f in fm.getFunctions(True):
    callees = [c.getName() for c in f.getCalledFunctions(monitor)]
    functions.append({
        "name": f.getName(), "entry": str(f.getEntryPoint()), "size": int(f.getBody().getNumAddresses()),
        "external": f.isExternal(), "thunk": f.isThunk(), "callees": callees[:50],
        "calls_dangerous": sorted(set(callees) & DANGEROUS),
        "params": f.getParameterCount(),
    })

# decompile the most interesting internal functions first: those calling dangerous APIs, then the largest
internal = [fn for fn in functions if not fn["external"] and not fn["thunk"]]
internal.sort(key=lambda fn: (len(fn["calls_dangerous"]) == 0, -fn["size"]))
decompiled = {}
for fn in internal[:max_decompile]:
    func = getFunctionAt(toAddr(fn["entry"]))
    if func is None:
        continue
    res = decomp.decompileFunction(func, 30, monitor)
    if res and res.decompileCompleted():
        decompiled[fn["entry"]] = res.getDecompiledFunction().getC()

out = {
    "program": program.getName(), "language": str(program.getLanguageID()),
    "compiler": str(program.getCompilerSpec().getCompilerSpecID()),
    "image_base": str(program.getImageBase()), "function_count": len(functions),
    "functions": functions, "decompiled": decompiled,
}
fh = open(out_path, "w")
fh.write(json.dumps(out))
fh.close()
print("ReconX export written: %s (%d functions, %d decompiled)" % (out_path, len(functions), len(decompiled)))
