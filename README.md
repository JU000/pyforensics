# pyforensics

**Volatility 3 plugins that search a memory image for what a Python process hides or deletes.**

Python malware can leave little on disk: the code is decoded in memory, runs, and deletes its files. pyforensics looks for what is
left in the memory of the running process: hidden code, forged objects, hooks in the interpreter, injected scripts, and credentials that
the program has already deleted.

- Linux and Windows x64 memory images, CPython 3.8 to 3.15
- No Python debug symbols and no extra packages needed
- Nine plugins, used like Volatility's own

Entry for the 14th Volatility Plugin Contest (2026) by Juhyeon Han, DFRC, Korea University.

**Read more:** [write-up](docs/WRITEUP.md) · [sample memory images](docs/SAMPLES.md) · [plugin reference](docs/PLUGINS.md) ·
[supported versions and limits](docs/SUPPORTED_VERSIONS.md) · [test results](results/README.md)

## Example

A poisoned package starts together with a web service, reads three credential files, deletes itself from disk and keeps a thread running.
This is what the memory image still shows:

![What the payload did, what is left on disk, and what is still in memory](docs/img/case_a.svg)

```
$ vol ... linux.python.structural --pid 1498            # which code does not belong here?
Check                    Severity    Name       Detail
string-defined-function  suspicious  harvest    … stdlib module 'site' … exec() of code inside that module (e.g. a .pth line …)
string-defined-function  suspicious  upload     … (same)
string-defined-function  suspicious  telemetry  … (same)
```

Real output, shortened to the relevant columns and rows. The incident is a harmless simulation with fake credentials, and its memory
image, `final_linux`, is one of the [samples](docs/SAMPLES.md).

## Installation

1. Install [Volatility 3](https://github.com/volatilityfoundation/volatility3). The plugins were tested with version 2.28.2.
2. Get this repository.
3. Point Volatility at the `plugins` directory with `-p`. Nothing has to be copied or built.

```
pip install volatility3==2.28.2
git clone https://github.com/JU000/pyforensics.git
cd pyforensics
vol -p plugins -f memory.vmem windows.python.runtime
```

For a Linux image, Volatility also needs the symbols of its kernel (`-s <directory>`), as for every Linux plugin. The sample package
contains them. For Windows, Volatility downloads the kernel symbols itself.

## Plugins

Use `linux.python.<name>` or `windows.python.<name>`.

| Plugin | Question it answers |
|---|---|
| `runtime` | Which processes run Python, even under another name? Which version? |
| `structural` | Is an object, module or function something else than it claims to be? |
| `hooks` | Is anything hooked into the interpreter, and where does its code come from? |
| `code` | Is there code that nothing refers to, that is still in `marshal` form, or that was deleted? `--dump` writes `.pyc` files |
| `remotedebug` | Was a script injected with `sys.remote_exec` (Python 3.14+)? |
| `freed` | Which strings, credentials and other objects did the program delete? |
| `stack` | What is each thread doing, with which values? |
| `modules` | What is imported, and what is hidden? `--verify`: is it the code that is in the file? |
| `objects` | What is the value behind a global, an attribute or an address? |

Every option and every check: [docs/PLUGINS.md](docs/PLUGINS.md).

## Usage

```
# 1. Which processes run Python
vol -s symbols -p plugins -f mem.vmem linux.python.runtime

# 2. What does not belong there (each row says why)
vol -s symbols -p plugins -f mem.vmem linux.python.structural
vol -s symbols -p plugins -f mem.vmem linux.python.hooks
vol -s symbols -p plugins -f mem.vmem linux.python.code
vol -s symbols -p plugins -f mem.vmem linux.python.remotedebug

# 3. One process in depth
vol ... linux.python.stack --pid 1234 --locals --generators          # what each thread was doing
vol ... linux.python.modules --pid 1234 --app-only --hidden          # what was imported, and hidden
vol ... linux.python.objects --pid 1234 --path __main__.config       # the value of a global or attribute
vol ... linux.python.freed --pid 1234 --type str bytes               # what the program deleted
vol ... -o out/ linux.python.code --pid 1234 --dump                  # recovered code as .pyc
```

`--pid` takes several values (`--pid 1 2 3`). `-r csv` and `-r json` give output for scripts.

To try it without an image of your own, take the sample `final_linux` or `final_win`. Each has something to show for all nine plugins:
[docs/SAMPLES.md](docs/SAMPLES.md).

The plugins also help where no malware is involved, for example to recover the Python code that an AI agent ran:
[AI agents](results/AI_agents.md), [AutoGen](results/AG_autogen.md).

## How far to trust the output

**`Severity` says where to look first. It is not a verdict.** In three blind tests the plugins printed at least part of the evidence for
28 of 33, 29 of 31 and 22 of 26 items, but they flag little. In the [last test](results/BL5_score.md) no flag touched a true item, and
the only process with `suspicious` rows was a clean one.

- Read the `info` rows too, and compare the file name of the code with the place where it is found.
- Changed values in dictionaries and lists are printed, not marked.
- Free-threaded Python builds are supported by `runtime` and the script path of `remotedebug` only. macOS, 32-bit Python, ARM64 and PyPy are not
  supported.

All limits: [write-up, section 7](docs/WRITEUP.md#7-limits) and [docs/SUPPORTED_VERSIONS.md](docs/SUPPORTED_VERSIONS.md).

## Development

- Unit tests, on synthetic memory: `pip install pytest`, then `python -m pytest tests`
- Machines and dumps for the tests: `setup-windows.ps1` and `lab/vmlab.py` (they expect the author's drive layout; see their comments)

## License

Volatility Software License 1.0 ([LICENSE](LICENSE)). Third-party material: [docs/THIRD_PARTY.md](docs/THIRD_PARTY.md).
