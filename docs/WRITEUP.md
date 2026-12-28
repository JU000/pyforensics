# pyforensics: finding what a Python process hides or deletes, for Volatility 3

Submission to the 14th Volatility Plugin Contest (2026).
Author: Juhyeon Han, DFRC, Korea University. Individual entry. **The nine plugins are one single entry.**


A poisoned package starts together with a web service. It reads three credential files, deletes itself from disk and
keeps a thread running. This is what is left afterwards, and which of the nine plugins shows it:

![What the payload did, what is left on disk, and what is still in memory](img/case_a.svg)

```
$ vol ... linux.python.structural --pid 1498            # which code does not belong here?
Check                    Severity    Name       Detail
string-defined-function  suspicious  harvest    … stdlib module 'site' … exec() of code inside that module (e.g. a .pth line …)
string-defined-function  suspicious  upload     … (same)
string-defined-function  suspicious  telemetry  … (same)

$ vol ... linux.python.stack --pid 1498 --locals        # where does it send the data?
TID   Function   File      Line  Variable  Value
1508  telemetry  <string>  35    upload    <function upload defaults=('http://collect.pyfir.invalid/u/pyfiradc9204',)>

$ vol ... linux.python.freed --pid 1498 --type str bytes    # which credentials must be replaced?
State  Heap             Type  Preview
free   malloc           str   '[default]\naws_access_key_id = AKIAPYFIRADC92043728\naws_secret_access_key = …
free   malloc/largebin  str   'apiVersion: v1\nkind: Config\nclusters: …
free   malloc           str   '# service configuration (fake values)\nDATABASE_URL=postgresql://svc:PYFIR…
```

This is real plugin output, shortened to the relevant columns and rows. The incident is a harmless simulation made for this
entry, with fake credentials, and its memory image is part of the submission.

## Summary

**pyforensics searches a memory image for what a Python process hides or deletes.** It is a set of nine Volatility 3 plugins, for Linux and
Windows x64 images and CPython 3.8 to 3.15, that look for:

- code that no function, module or frame admits to, and code still in `marshal` form;
- objects whose type pointer or type name lies about what they are;
- hooks installed in the interpreter, from `sys.settrace` to native audit hooks;
- strings, credentials and code that the program deleted;
- scripts injected with Python 3.14's `sys.remote_exec`, after the script file is gone.

No Python debug symbols are needed. The plugins run like Volatility's own: point `-p` at the directory and go.

| | |
|---|---|
| Volatility | Volatility 3, tested with 2.28.2 |
| Images | Linux x86-64 (glibc), Windows x64. Tested on Ubuntu 24.04 and Windows 10 Pro 22H2 (build 19045) |
| Python | CPython 3.8–3.15, default builds. Free-threaded builds: `runtime` and the `remotedebug` script path only |
| Extra dependencies | none |
| Tests | 295 unit tests; every plugin scored against ground truth on full memory images of lab machines |

## 1. Motivation

**Attackers use Python where the disk shows little.** Three patterns from recent public reports:

- *Start-up hooks in poisoned packages.* `litellm` 1.82.8 [1] and `agent-framework` 1.26.1 / 1.26.2 [2] carried a
  `.pth` file. Python runs such a file at every interpreter start, so the payload also enters processes that
  never import the package.
- *Stealers that bring their own interpreter.* PXA Stealer ran a Python interpreter renamed to `svchost.exe` [3].
- *AI agents that run generated code.* Prompt injection has been shown to reach code execution in an agent framework
  (CVE-2026-26030, Semantic Kernel) [4]. What the agent ran is often only in the agent's memory.

**Responders have good tools for what a Python program is doing.** The DFRWS 2025 plugins of Ali, Case and Ahmed [5]
opened this area: they recover classes, instances, modules, functions, code and call stacks. Their paper names
manipulated Python objects as future work. Ali's dissertation [6] describes 68 evasion techniques, seven of which evade
all three module-listing plugins tested there, and proposes scanning for code objects. pyforensics starts from these open questions.

**So pyforensics asks a different question.** Not "what does this program contain?" but "what is in this interpreter that
should not be there, and what was there a minute ago?"

## 2. The plugins

All plugins exist as `linux.python.<name>` and `windows.python.<name>`, with the same options.

![Which plugin reads which part of a Python process](img/coverage.svg)

| Plugin | Question it answers |
|---|---|
| **Locate** | |
| `runtime` | Which processes run CPython, whatever the process is called? Which version and build? Which interpreter thread is which OS thread? |
| **Detect** | |
| `code` | Is there code that nothing refers to, that came from a string or from `marshal`, or that was freed? `--dump` writes `.pyc` files for the target version |
| `structural` | Does any object, module or namespace differ from what it claims to be? |
| `hooks` | Is anything installed at the interpreter's hook points, and where does its code come from? |
| `remotedebug` | Was a script injected with `sys.remote_exec` (PEP 768 [7], Python 3.14+)? |
| **Recover** | |
| `freed` | Which strings, bytes and other objects did the program delete? |
| **Inspect** | |
| `stack` | What is each thread doing, with which local variables? Where do suspended coroutines wait? |
| `modules` | What is imported, and from where? Which modules are hidden? `--verify`: is the code in memory the code in the file? |
| `objects` | What are the values behind a global, an attribute, or an address printed by another plugin? |

Findings carry a severity. `suspicious` means "look here", `info` means "listed, with the reason why it is probably
harmless". Neither is a verdict (section 5.3 shows why).

## 3. Walkthroughs

### 3.1 A poisoned dependency, in detail

The example at the top is case A of the sample image `final_linux`, which holds eight cases in 16 Python
processes and gives each of the nine plugins something to show. Everything in it is a harmless simulation written for this project: fake credentials, `.invalid` host names, loopback
traffic.

- **The clean copy stays quiet.** Process 1500 is the same service in a clean environment. `structural` prints no
  `suspicious` row for it.
- **Why the three functions stand out.** They were compiled from a string, and their globals are those of the
  standard-library module `site`, although `site` does not define them. That is the shape a `.pth` line leaves.
- **The code can be read.** `code --pid 1498 --dump` writes the three functions as `.pyc` files. Their constants
  include the files they read and the path of the deleted `.pth` file.
- **What was not recovered:** the `.pth` line itself. The other 16 of 17 indicators were found.

The other cases are in [results/FINAL_linux.md](../results/FINAL_linux.md): a layered `marshal` loader, a `python -c`
shell, a hijacked AI agent, a `sys.remote_exec` injection, password-capturing hooks in a login service, a notebook agent,
and a collector under a renamed interpreter. The Windows image `final_win` also holds eight cases, among them a stealer
on a renamed `svchost.exe`, its PyInstaller version, and an interpreter whose program and DLL were both renamed:
[results/FINAL_windows.md](../results/FINAL_windows.md).

### 3.2 Two loading techniques from published malware

These two processes repeat how a real malicious package loaded its code, as described in the public reports. The
payloads are harmless replacements. The memory image is `rw_real` in the sample package.

**A package that replaces `requests` and `socket`.** `dbgpkg` put proxy objects in the place of the two modules, so
that its own code ran whenever the program used them [11]. To the program, both still work:

The outputs in this section are shortened to the relevant rows and columns.

```
$ vol ... linux.python.structural --pid 17707

Check                   Severity    Name      Detail
namespace-substitution  suspicious  requests  sys.modules['requests'] holds a Proxy
namespace-substitution  suspicious  socket    sys.modules['socket'] holds a Proxy
```

**A package that hides its payload in bytecode.** `fshec2` kept its payload in a compiled file, `full.pyc`, and loaded it with
`importlib` instead of a normal `import` [12]. In the version tested here the file is also deleted after loading. The import list of
the process does not contain the module, but the module object is still there:

```
$ vol ... linux.python.modules --pid 17705 --hidden --app-only

Name  Listed  Kind      File                       Loader                Notes
full  no      bytecode  …/fshec2_pkg/full.pyc      SourcelessFileLoader  module object not in sys.modules
```

`code --pid 17705 --all --dump` writes its functions as `.pyc` files, although the file is gone from disk. The
disassembly of `get_path`, shortened, shows what it collects:

```
LOAD_GLOBAL  getpass    LOAD_ATTR  getuser
LOAD_GLOBAL  socket     LOAD_ATTR  gethostname
LOAD_GLOBAL  os         LOAD_ATTR  listdir   …
LOAD_CONST   ('user', 'host', 'dirs')
```

The test program compiles the payload itself, so it also left its own copy of this code, listed as `unattached`. A real
sample would not leave that copy.

This second case also shows a limit. The plugins list the hidden module, but as `info` and not as `suspicious`,
because ordinary programs also hold modules that are not registered, `six.moves` for example. An analyst has to look
at the list.

### 3.3 Not only malware: what did the AI agent run?

Coding and data agents write Python and run it, in a notebook kernel, with `exec`, or in short-lived child processes.
Afterwards the question is often simply what they ran. This was tested with a scripted agent and with the real
framework AutoGen 0.7.5. In both, fixed replies took the place of the model, and the memory image was taken about ten
seconds after the last step. Each session ran the same six kinds of snippet.

| What the agent did | What was still in memory | Plugin |
|---|---|---|
| Ran a notebook cell | The full source of every cell, in the kernel process itself, also without the agent's transcript | `freed --include-live` |
| Defined a function | The live function, under the kernel's file name (`/tmp/ipykernel_…`) or `<string>`. `--dump` writes it as `.pyc` | `code --all` |
| Ran a temporary script and deleted it (AutoGen) | All 6 file names. AutoGen names a script after the SHA-256 of its text, and each name matched a recovered source, so the text is shown to be the file that ran | `freed --include-live` |
| Deleted a secret it had read | The value, in 2 of 3 processes of the first test and in none of the AutoGen test | `freed` |
| Started a child Python | Nothing of the child, which had exited. The code is in the parent, as text | `freed --include-live` |

So in these two tests the code the agent ran was recovered well while its process was still running, and a deleted value only sometimes. The
images of these two tests are not in the sample package, but case H of `final_linux` repeats the notebook test: the
source of all six cells was recovered in full. Case H of `final_win` does the same for an agent without a notebook. Details: [AI](../results/AI_agents.md), [AutoGen](../results/AG_autogen.md).

## 4. How it works

### 4.1 Finding the interpreter without symbols

From 3.13 on, CPython places a table of its own structure offsets (`_Py_DebugOffsets`) at the start of `_PyRuntime`,
marked with a cookie. The plugins scan for the cookie and read the layout from the image. For 3.8–3.12 they find `_PyRuntime`
through the exported symbols present in memory and use bundled tables. These are generated by a small C program that
prints `offsetof()` against the CPython headers (`tools/gen_offsets`). Every CPython structure offset comes from one
of these two sources, never from plugin code. (On 3.13+ the bundled tables also supply the fields that the in-memory
table lacks.)

The search looks at the files mapped into a process, not at the process name. When their names do not lead to an
interpreter, the plugins look for a mapped ELF or PE image that defines the symbol `_PyRuntime`, which extension modules need,
and take the version from the image and not from its name. `runtime` says so in its notes.

On Windows, much of a DLL's export table is often not in memory, above all when only one process uses the DLL. The plugins
then find `_PyRuntime` by its section or by the structure it points to, and the built-in types through living objects.

This layer is infrastructure and not claimed as new: G DATA's work [8] already walks Python objects of versions 2.7 to
3.14 from Volatility 3 process dumps.

### 4.2 Code first, not modules first

Looking for code through modules and functions misses code that is attached to neither. `code` scans writable memory
for code objects, then asks for each one: which function, frame, generator or constant refers to it? What remains is
reported as `unattached`, together with the object that holds it. Code held by known library machinery, such as Cython
functions, is listed only with `--all`. It also:

- parses `marshal` data in `bytes` and `bytearray` objects, `.pyc` images and freed memory, with a reader written in Python that
  follows the *target's* format and never calls the analysis host's `marshal.loads`;
- finds code objects in freed memory;
- restores bytecode that the adaptive interpreter (3.11+) rewrote, so that a dumped `.pyc` loads in the target
  version. What cannot be recovered is written as `'<pyf-lost>'`, so partly freed code can still be disassembled.

The dissertation [6, section 4.6.4] proposes enumerating code objects and probing for `marshal` data. The author
knows of no earlier implementation.

### 4.3 Structure over claims

`structural` does not ask an object what it is. A module is an object with a valid dictionary and a matching name; a
function has valid code, globals and name fields. The plugin tests these layouts first and compares the result with the type
pointer and type name second. The same idea applies one level up: a function that claims to come from a
standard-library file must live in the namespace of that module, and that namespace must come from a real import. The
file name alone is never enough, because the author of the code chooses it.

### 4.4 Hooks against the default state

Most hook points have a value that the interpreter keeps for itself, for example `interp->import_func` for
`__import__`. `hooks` reads each hook point where the interpreter stores it, compares it with that reference, and
describes what it finds: function, file and line, or the mapped library. It covers trace and profile functions,
`sys.monitoring`, Python and C audit hooks, the frame evaluation function (PEP 523), import hooks, builtins, codecs,
exception hooks, replaced functions and methods, swapped `__code__`, signal handlers, log filters and switched-off
loggers. The checks for swapped `__code__`, replaced instance methods, signal handlers and log filters were added after
blind test 3. They are not part of the hook test in section 5.1, and their detection is shown on Linux only.

### 4.5 Reading what was deleted

CPython's small-object allocator overwrites only the first word of a freed block. The type pointer of most objects
survives, and so does the content, until the block is reused. `freed` walks the allocator's pools and decodes these
blocks. Objects above 512 bytes live in the C heap, so the plugin also parses glibc chunks and the Windows NT heap.
There the type pointer is usually lost, and strings are recognised by their internal consistency instead.

### 4.6 Remote debugging leaves a trace

`sys.remote_exec` makes a running process execute a script file. CPython writes the script's path into the thread
state and does not clear it afterwards. `remotedebug` reads this path, a freed copy of it, and, on idle processes, the
source of the script itself. No attack that uses this feature is known yet; the plugin is preparation.

## 5. Evaluation

All programs in the tests are harmless simulations written for this project, or ordinary open-source applications.
**No real malware was used.** Target processes recorded the ground truth themselves, in most tests as exact object
addresses. Conditions and exceptions for each test are in [appendix A](#appendix-a-test-details).

### 5.1 Does it find what is there, and stay quiet otherwise?

False alarms are counted for `structural` and `hooks`. `code` has no severity: it also lists ordinary generated and
freed code, and an analyst has to read that list.

| Test | Found | False alarms |
|---|---|---|
| Seven hiding tricks: variants, made for this project, of techniques in the taxonomy [6] (they differ from its text, see A.1), on 3.8–3.15, Linux and Windows | 7 of 7 on every version | No `suspicious` row in the clean processes |
| The same seven techniques as the text of [6] describes them, on 3.8–3.15, Linux | 6 found, and 2.4 (code kept in a plain dictionary) in one of two forms, after two fixes that this test led to. First run: 4 found, 2.4 and 3.4 in one of two forms, 1.12 only `info` | No `suspicious` row in the clean processes |
| Planted hooks, up to 17 kinds, on 3.8–3.15 | All, on every version | No `suspicious` row in the clean processes |
| Loading chains of five published malware cases, 9 processes (section 3.2) | 7 flagged, 2 listed as `info` only. The first run missed two; a check was then added for them | 2 rows from Werkzeug in the infected Flask process |
| Real applications, first set: eight processes (Flask, Django, FastAPI, aiohttp, Jupyter, …) | – | 7 `suspicious` rows in three processes, none in the other five, after the rules were changed with these programs in view (first run: 2,440 rows) |
| Real applications, AutoGen (an AI agent framework): three processes | – | 22 rows in two processes |
| Real applications, second set: 13 processes (Celery, Scrapy, Ansible, SQLAlchemy, scikit-learn, pandas, …) | – | 50 rows in ten processes. After two rule changes that this test led to: 27 rows in six |
| Deleted small objects, 100 per kind, idle processes | 90–100 of 100 for `str`, `bytes`, `int`, `float`, code. Freed lists lose their first item on every version, and some kinds lose more on older ones (A.1) | – |
| Renamed interpreters on Linux: 11 processes, 3.8–3.15, one of them deleted from disk and one that never was a file | 11 of 11, with the right version | No other process listed |
| Renamed interpreter DLLs on Windows: 8 processes, 3.8–3.15, two of them named after another version | 8 of 8, with the right version. An earlier dump led to a fix (appendix A.1) | No other process listed |
| Script path of `sys.remote_exec` | Every injected process | – |
| Stack, locals, modules, object values | Every checked item correct, in one test program per version (about 50 items each) | – |

### 5.2 The incident images

An indicator is a known string of the case: a stolen value, a path, a URL. It counts as recovered when any plugin prints
it for that process, also when an `objects` query asked for a name. **It does not have to be flagged.** In cases D, E and I
neither `structural` nor `hooks` flags anything. D shows as freed code in `code`, E as a `svchost.exe` that runs Python
in `runtime`, and I as a renamed interpreter in `runtime` with an unregistered module in `modules --hidden`. H is ordinary agent use: nothing is flagged on
Linux, and one function that the agent defined on Windows. The two `hooks` rows of E2 come from PyInstaller, not from the stealer. The plugins were improved while these cases were built, so this is a demonstration and not an independent test.

| Image | Case | Indicators recovered |
|---|---|---|
| Linux | A poisoned `.pth` | 16/17 |
| Linux | B layered `marshal` loader | 8/8 |
| Linux | C `python -c` shell | 15/16 |
| Linux | D hijacked AI agent | 7/7 |
| Linux | F `sys.remote_exec` injection | 6/6 |
| Linux | G hooks in a login service | 6/6, and 3 of 4 planted hooks `suspicious` in `hooks` |
| Linux | H notebook agent | 1/1, and the source of 6 of 6 cells |
| Linux | I renamed, deleted interpreter with a hidden module | 5/5 |
| Windows | A poisoned `.pth` | 16/17 |
| Windows | B layered `marshal` loader | 8/8 |
| Windows | E stealer on a renamed bundled interpreter | 27/27 |
| Windows | E2 the same stealer packed with PyInstaller | 25/26 |
| Windows | F `sys.remote_exec` injection | 6/6 |
| Windows | G hooks in a login service | 6/6, and 3 of 4 planted hooks `suspicious` in `hooks` |
| Windows | H AI agent | 1/1, and the source of 6 of 6 pieces of code |
| Windows | I renamed interpreter and DLL with a hidden module | 5/5 |

A script in the submission reproduces this table (section 8). The hook that `hooks` missed replaces `hashlib.pbkdf2_hmac` by a function of the
same name (section 7); `structural` flags that function. Three more images of the sample package hold the planted
hooks, the seven hiding tricks, and the loading chains with the real applications, so these rows of section 5.1 can also
be repeated for Python 3.10–3.14 (3.8–3.14 for the loading chains).

### 5.3 Blind tests

Tests written by the tool's author tend to suit the tool. Therefore three tests were made with two separate AIs.
One, in its own conversation, planted the evidence, wrote an answer key and later scored the report. The other,
Claude, examined the memory image with the plugins and wrote the report that was scored, before the key was opened. The
entrant reviewed the reports of tests 3 and 4 and used them to decide which weaknesses to fix. A hash recorded before
the analysis shows that the key was not changed. The plugins were not changed between dump and score, and the scores are
published unchanged. Claude had also written the brief for the scenarios.

They are numbered 3 to 5 because two internal tests came before them. The reports scored lower in those (34 of 43 and 26 of 36); they are in appendix A.2.

*Tool* counts only what the plugins printed. *Report* adds disassembly, decoding and raw memory searches.

| Test | Scored items | Tool: correct / partial / missed | Report: correct / partial / missed | Processes judged correctly in the report |
|---|---|---|---|---|
| 3, Linux, 8 services | 33 | 11 / 17 / 5 | 30 / 3 / 0 | 8 of 8 |
| 4, Windows, 8 services | 31 | 12 / 17 / 2 | 31 / 0 / 0 | 8 of 8 |
| 5, Windows, 7 services | 26 | 5 / 17 / 4 | 26 / 0 / 0 | 9 of 9 |

Tests 3, 4 and 5 had 3, 4 and 3 more items that were expected to be gone from memory. None was reported as found.

**The plugins print at least part of the evidence for most items (28 of 33, 29 of 31 and 22 of 26), but the full answer for only a
fifth to two fifths of them, and they flag little. The verdicts in the reports needed further analysis.** In test 4 only 1
of the 12 correct tool items rested on a flag. If an item counts only when the tool singles it out, the tool's score
there is 6 / 20 / 5.

**Test 5 used the plugins as submitted and has the lowest tool score of the three. No flag touched a true item, and the only
process with `suspicious` rows was a clean one.** Counted strictly, its tool score is 0 / 22 / 4. Both implants were listed, but only as
`info`; section 7 gives the reason. Two of the four compromised services were abused without any foreign code. The tests are not fully
independent, and they differ too much to show a trend; appendix A.2 gives the details.

Their main value was their failures. They brought to light log filters that hide entries,
swapped `__code__`, and a credential-stealing audit hook rated only `info`. These were fixed afterwards with general
rules; appendix A.2 says where the later results are. The weaknesses found in test 5 are not fixed.

## 6. Relation to earlier work

| Work | What it gives | What pyforensics adds |
|---|---|---|
| Ali, Case, Ahmed, DFRWS 2025 [5] | The first structured view of the Python runtime in Volatility 3: classes, instances, modules, functions, code, stacks | Detection of hidden, forged, injected and freed evidence. `stack`, `objects` and `modules` follow their ideas, for more Python versions |
| Ali, dissertation [6] | A taxonomy of evasion techniques, and proposals for code-object scanning | An implementation and measurements |
| MEM-SBOM [9] | Which software a process loaded, for supply-chain analysis. It also finds modules missing from `sys.modules`, with a wider search than `modules --hidden` | Not a goal of pyforensics. Its `modules` is supporting tooling |
| G DATA, "Python Object Introspection" [8] | Object walking for many versions, with py-spy on process dumps made by Volatility 3 | The multi-version goal is the same, and nothing new is claimed there |
| Ying Li, 2015 contest [10] | Python strings and dictionaries from the heap (Volatility 2) | Typed recovery of *freed* objects |

The DFRWS plugins and pyforensics complement each other: use the former to see the application, and the latter to look
for what tries not to be seen.

The author knows of no earlier Volatility plugin for these parts: enumeration of unattached, marshalled and freed Python
code; checks of an object's layout against its claimed type; analysis of the interpreter's hook state; `sys.remote_exec`
traces; and typed recovery of freed Python objects.

## 7. Limits

- **The process must still be running at capture.** Memory of a finished process is not searched.
- **Freed data does not last.** In the tests, a process that allocated blocks of the same size had reused it within 30 seconds.
- **An interpreter can still hide from the search.** On Linux, a renamed one that was built without exported symbols is
  missed; `runtime --scan-all` finds it for Python 3.13 and later only. On Windows, an image whose PE header was wiped is missed. A
  DLL loaded from memory without a file was only simulated.
- **A replaced module function with the same name is missed by `hooks`.** Its rule needs another name, because
  `from x import y` looks the same. `structural` still flags the function when its code came from a string.
- **A replaced library method can hide an implant from the flags.** `structural` rates a function by the class that holds it or by
  its `__module__`. If an implant puts one function into a standard library class, or runs under the name of a library module, its rows drop to `info`.
  The foreign file name is still printed. Blind test 5 showed this. An object whose `__class__` was swapped is not
  reported as such either.
- **Changed plain data is shown, not flagged.** A new administrator in a dictionary looks like any other entry.
- **Ordinary libraries cause `suspicious` rows.** 15 of the 24 real-application processes tested had at least
  one, and 11 after the last rule changes (section 5.1). One row can stand for many functions. The severity says where to look first. It is not a verdict.
- **Origin can be faked.** Severity depends on where code comes from. A malicious package that stays registered as a
  normal module gets `info`, with the row still listed. So does code under a library file name when its globals carry a
  copied `ModuleSpec`. So does a hidden module that was loaded with `importlib`
  (section 3.2).
- **Free-threaded builds** are identified, but only `runtime` and the `remotedebug` script path support them.
- **Not supported:** macOS, 32-bit Python, ARM64, PyPy, Python before 3.8. musl-based systems are untested, and
  recovery of large freed objects will not work there.
- **One test platform each:** Ubuntu 24.04 (kernel 6.8) and Windows 10 Pro 22H2 (build 19045.2965), x64. Windows 11 was
  not tested. Blind test 4 and earlier Windows dumps ran on a preview build (Windows 10 Insider Preview 16184). The Windows
  tests in section 5.1 and the sample image were then made again on 22H2 with unchanged plugins and gave the same results, apart from a few
  deleted objects ([W22H2](../results/W22H2_windows.md)). Blind test 5 ran on 22H2.

The full list, per version and plugin, is in [SUPPORTED_VERSIONS.md](SUPPORTED_VERSIONS.md).

## 8. Try it

The usage guide is in [README.md](../README.md), every option in [PLUGINS.md](PLUGINS.md), and the images are described in [SAMPLES.md](SAMPLES.md).

- Source: <https://github.com/JU000/pyforensics> (Volatility Software License 1.0)
- Memory samples: <https://github.com/JU000/pyforensics/releases/tag/v1.0> (2.5 GB compressed; six images, start with `final_linux`, 0.5 GB, or `final_win`, 0.7 GB; kernel symbols, ground truth, checksums;
  each image can be downloaded alone)

```
vol -s $SAMPLES/symbols -p plugins -f $SAMPLES/final_linux/final_linux.vmem linux.python.runtime
vol -s $SAMPLES/symbols -p plugins -f $SAMPLES/final_win/final_win.vmem windows.python.runtime
```

To reproduce the table in section 5.2 (about 9 and 12 minutes on the development machine):

```
VOL=vol tools/run_ir.sh final     $SAMPLES out_final  &&  python tools/ir_score.py out_final
VOL=vol tools/run_ir.sh final-win $SAMPLES out_win    &&  python tools/ir_score.py out_win
```

To score the technique images on their own ground truth:

```
VOL=vol tools/run_corpus.sh hooks     $SAMPLES out_h1
VOL=vol tools/run_corpus.sh taxonomy  $SAMPLES out_t1
VOL=vol tools/run_corpus.sh realworld $SAMPLES out_rw
```

## 9. Why this entry should win

- **Creativity.** It looks for Python evidence where the interpreter does not list it: code without an owner, objects
  that contradict their own type, freed memory, and the trace of a debugging feature introduced in Python 3.14.
- **Usefulness.** It answers what a responder asks: which process, what code, where does it send, which credentials to
  replace. It also worked on the renamed and bundled interpreters tested, needs no Python debug symbols, and runs on Linux and Windows.
- **Effort.** Eight Python versions on two operating systems, two C heaps, a version-aware `marshal` reader, and
  scored tests for every plugin.
- **Completeness.** Nine plugins that cover an investigation from finding the interpreter to a dumped `.pyc`, with the
  same options on both systems.
- **Clarity and honesty.** Each result names its test and its limits, including three blind tests with their failures.

## Appendix A: test details

### A.1 Controlled tests

- **Hiding tricks.** The seven programs were first built from the technique names in the taxonomy [6], before its text
  had been read, and the detectors were developed with these versions at hand. The text describes seven ways to hide a *module*
  from three plugins that list modules. The variants differ from it: the type swap uses an ordinary class instead of
  `dict`, the renamed type is not a module type, the resurrected object is not a module, and the `marshal` data is in
  a `bytes` object, not a `bytearray`. The "namespace substitution" variant is a different trick: it replaces entries of
  `sys.modules` and `__builtins__`, while the text means code kept in a plain dictionary. So 7 of 7 is a result for these
  variants. The techniques were then rebuilt from the text. The first run showed two gaps: `structural` trusted a
  standard-library file name when the globals had no `__name__`, and `code` did not read `bytearray` objects. After
  the fixes, 1.12 and 3.4 are found on every version. 20 other images gave the same rows as before. The form of 2.4
  that is still missed is an ordinary function that a dictionary refers to; nothing about it is forged. Both results
  are in `results/T2_taxonomy_text.md`.
- **Hooks.** The number of planted kinds depends on the version: 15–17 on Linux, 14–15 on Windows. The Windows tests
  leave out the two hooks that need a native library.
- **Published loading chains.** W4SP, `cookiezlog`, `fshec2`, `dbgpkg` and a poisoned `.pth`, on 3.8–3.14. A process
  counts as flagged when a `suspicious` row has the address that the target recorded for its malicious object. The two
  processes that were only listed are both `fshec2`. The first run missed both W4SP processes, and its hit on the `.pth` case
  was a harmless object. The check that now finds them was written after that run.
- **Real applications.** These are 24 processes, not a broad corpus. Almost all rows come from libraries that do for good
  reasons what malware also does. In the first set and AutoGen they build functions with `exec`: `typing_inspection` (7
  rows for 91 functions), `fastjsonschema` (18 rows), Werkzeug (4). `hooks` prints one row for functions that were made at
  the same place in one module and have bytecode of the same size, and names each of them. Without this, the first set has
  35 rows and AutoGen 78; the affected processes are the same. The second set adds libraries that put their own objects into `sys.modules`,
  such as Twisted and cffi (22 rows), three rows for functions that Ansible
  renames, and one row that was an error in a check. Two rules were then changed, and these 23
  rows are gone. The 27 that remain are not an independent result, because the rules were changed with these programs in
  view. The same holds for the 7 rows of the first set. Only the AutoGen rows and the 50 rows of the second set were
  measured before a rule was changed for them. One row can stand for many functions: the 27 rows cover 419 functions, 390 of
  them in scikit-learn. `code` was not run on the second set. No detection in the other test images changed. Details: [RW](../results/RW_realworld.md), [AutoGen](../results/AG_autogen.md),
  [second set](../results/FP2_apps.md).
- **Deleted objects.** Lists, and tuples up to 3.13, lose their first item when freed; the strings they held are still
  found. Functions up to 3.10 lose their name; their code object is still found.
- **Renamed interpreters.** The search by content was written on 26 December, after a review of this text showed that
  renamed files were missed. The dump was made after that and the plugins were not changed for it. Details:
  [RN](../results/RN_renamed.md).
  On Windows the first dump of this test showed a larger fault: with normal names too, most plugins failed when only one process
  used the interpreter DLL (only 54 of 196 object values were read in the renamed processes, 38 of 196 in the controls). Earlier Windows
  images had not shown it. The table gives the result of a second dump, taken after the fix, with the plugins unchanged
  between dump and score. A third dump, on Windows 10 22H2, gave the same result. Details: [RNW](../results/RNW_renamed_windows.md), [W22H2](../results/W22H2_windows.md).
- **`sys.remote_exec`.** The freed source of the script was recovered byte for byte on idle Linux processes for at
  least 10 minutes. It was gone within 30 seconds when the process allocated blocks of the same size. The test
  script had 229 bytes. `remotedebug` does not see the source of scripts above about 480 bytes; `freed` may.
- **Code in memory against its source file** (`modules --verify`). The rules were checked outside memory, on library
  files compiled by the real interpreter: no false difference in 299,301 code objects, after tuning on these same files. On
  18 memory images the first run had 6 false rows, all from one cause, which was then fixed.

### A.2 Internal tests and blind tests

Two internal tests came before the blind tests. Columns as in section 5.3:

| Test | Scored items | Tool: correct / partial / missed | Report: correct / partial / missed | Processes judged correctly in the report |
|---|---|---|---|---|
| 1 (internal), Linux, 5 processes | 43 | 33 / 4 / 6 | 34 / 4 / 5 | not scored |
| 2 (internal), Linux, 6 processes | 36 | 19 / 7 / 10 | 26 / 3 / 7 | 6 of 6 |

Test 2 had 4 more items that were expected to be gone from memory. None was reported as found.

- **Who wrote and scored them.** Internal tests 1 and 2 were written by a separate Claude agent inside this project. Claude
  also wrote the reports and scored them against the key. They are not independent. Blind tests 3, 4 and 5 were written, and also scored, by another AI in one conversation of its own.
  The result files of all five begin with `BL`, and the folders and dumps of tests 1 and 2 are still named `blind`. The hash of the key
  was recorded for tests 2 to 5, not for test 1.
- **How independent they are.** The author of test 2 had seen the project plan. Claude wrote the brief for tests 3 to 5,
  and the author had read Claude's report on test 3 before writing test 4, and those on tests 3 and 4 before writing test 5. In test 2 Claude knew how many processes and items there
  were. In test 4 Claude had seen five scenario file names before the run. In test 5 a memory search showed Claude, by accident, about 150 characters
  of the scenario script; the report says so. In test 1 the *Tool* column was completed
  after the key was opened, by searching the same output for strings that the report had not looked for.
- **Flags alone would mislead.** In test 2 the clean process had 299 `suspicious` rows and two infected ones had none. In
  test 4 they point at three of the five compromised services, and also at clean
  ones. The two services they miss were abused through their own normal functions, with no foreign code in them. In test 5 they point at none of the four compromised
  services and at one clean one, the licence server.
- **Why there is no trend.** The tests differ in platform, scenario, scoring and plugin version.
- **Items that could not be found.** In test 2, six of the 36 items were no longer in the image at all.
- **What the failures were.** Test 1 showed 2,028 false rows in a clean process, caused by memory pages missing from
  the image. Test 2 showed fake import finders that the plugins skipped and freed buffers that they could not see. Tests 3 and 4
  showed swapped `__code__`, log filters that hide entries, unreadable `Decimal` values and the under-rated audit hook. The fixes
  were checked against the other images. The results after each fix are in separate files marked as not blind
  (`results/BL*_after.md`; for test 1, the end of `results/BL_score.md`).

## References

1. StepSecurity, on the `litellm` compromise, March 2026. https://www.stepsecurity.io/blog/litellm-credential-stealer-hidden-in-pypi-wheel
2. Orca Security, on `agent-framework` 1.26.1 and 1.26.2, November 2026. https://orca.security/resources/research/microsoft-agent-framework-pypi-supply-chain-attack-versions-1-26-1-and-1-26-2-steal-cloud-credentials/
3. Beazley Security Labs, "Ghost in the Zip", August 2025. https://labs.beazley.security/articles/ghost-in-the-zip-or-new-pxa-stealer-and-its-telegram-powered-ecosystem
4. Microsoft Security Blog, "When prompts become shells", May 2026. https://www.microsoft.com/en-us/security/blog/2026/05/07/prompts-become-shells-rce-vulnerabilities-ai-agent-frameworks/
5. H. Ali, A. Case, I. Ahmed, "Memory Analysis of the Python Runtime Environment", DFRWS USA 2025, Forensic Science International: Digital Investigation 53, 301920. https://doi.org/10.1016/j.fsidi.2025.301920
6. H. Ali, "Advancing Cybersecurity Through Userland Memory Forensics: From Runtime Analysis to Security Applications", doctoral dissertation, Virginia Commonwealth University, 2026. https://doi.org/10.25772/qagm-sc94 Chapter 4 (taxonomy) and section 4.6.4 (proposals).
7. PEP 768, "Safe external debugger interface for CPython". https://peps.python.org/pep-0768/
8. M. Eckardt, "Python Object Introspection", cyber.wtf (G DATA Advanced Analytics), May 2026. https://cyber.wtf/2026/05/27/python-object-introspection/
9. H. Ali, A. Case, I. Ahmed, "What You See Is Not What You Execute: Memory-Based Runtime SBOM Generation for Supply Chain Security", arXiv:2606.22827, 2026. https://arxiv.org/abs/2606.22827
10. Y. Li, "Python Strings and SSH Keys", 2015 Volatility Plugin Contest. https://volatilityfoundation.org/2015
11. K. Zanki, "Backdoor implant discovered on PyPI posing as debugging utility", ReversingLabs, May 2025. https://www.reversinglabs.com/blog/backdoor-implant-discovered-on-pypi-posing-as-debugging-utility
12. K. Zanki, "When byte code bites: Who checks the contents of compiled Python files?", ReversingLabs, June 2023. https://www.reversinglabs.com/blog/when-python-bytecode-bites-back-who-checks-the-contents-of-compiled-python-files
