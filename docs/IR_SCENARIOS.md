# Incident-response value and case scenarios (draft, 2026-12-19)

Status: Linux cases A, C, D, F built and run (2026-12-19); case B added on Linux and all five run again in one dump
(2026-12-21, `ir_linux2`): `results/IR_linux.md`. Windows cases A, B, E (embeddable and PyInstaller) run in `ir_win` (2026-12-22): `results/IR_windows.md`. Every scenario is a self-written harmless simulation
(fake keys, fake C2 names under `.invalid`, loopback only, no real malware).

## 1. Is it useful in real incidents? Assessment

Where Python is actually used by attackers in 2025–2026, and how much of it pyforensics can see:

| Real-world pattern (sources in §5) | How often / how current | What memory holds that disk does not | pyforensics evidence today | Fit |
|---|---|---|---|---|
| **Supply-chain `.pth` startup hooks**: litellm 1.82.8 (Mar 2026), Hades, 26 packages (Jun 2026), Shai-Hulud copycat on PyPI (Jun 2026), Microsoft agent-framework 1.26.1/1.26.2 (Nov 2026), 14 wallet-themed packages (Dec 18, 2026) | Several campaigns per quarter; the payload runs in **every** interpreter start, including long-running services and AI agents | The decoded payload (exec'd from a string), the credential files it read, the data it packed for exfiltration, even after the package is removed | `structural`: code exec'd with a library module's globals (".pth line executed by site"), functions compiled from a string; `code`: unattached / synthetic-filename code, `--dump`; `freed`: large str/bytes (file contents, JSON) on glibc and now the NT heap | **High** |
| **Layered loaders**: base64/base85 → zlib/bz2 → `marshal` → `exec` (K7 Labs loader Nov 2025, VIPERTUNNEL Apr 2026, PyArmor-wrapped scripts) | Common in Python malware on Windows | The final stage's code objects and its config; the launcher file is often deleted | `code`: marshal-origin, unattached code, marshalled code inside bytes, `--dump` to `.pyc`; `objects`: config dicts; `stack`: what the beacon loop is doing | **High** |
| **Stealers with a bundled Python runtime** renamed to a system name (PXA Stealer ran as `svchost.exe`; Braodo ships its own runtime and `.pyc`) | Large campaigns (PXA: victims in 62+ countries) | The `.pyc` payload in memory, collected data | `runtime` keys on the mapped `pythonXY.dll`, not the exe name, so a renamed host is found (tested later in `ir_win`, cases E and E2, the second with PyInstaller). Stealers often exit quickly: memory only helps if captured while running | **Medium** |
| **Memory-resident Python shells on Linux servers** (Unit 42 CL-UNK-1211: reverse shells "built with Netcat, Bash and Python", Oct 2025–Apr 2026, chosen to reduce disk artifacts) | Routine in server intrusions | The one-liner's code (`<string>`), the C2 address in a live socket object, the commands received | `code` (`<string>` code), `stack --locals` (recv loop, buffers), `objects`; cross-check with `linux.sockstat` | **High** |
| **AI agent compromise**: prompt injection → tool → code execution (Microsoft: Semantic Kernel CVE-2026-26030; coding agents hijacked through issues / PR text) | Fast-growing; agents are mostly Python | The injected text, the tool-call arguments, the code the agent ran, secrets it touched, conversation state. Microsoft's guidance points responders to endpoint telemetry because the agent's own logs are incomplete | `freed` / `objects` (messages, tool args, generated code: `AI_agents.md`, `AG_autogen.md`), `code` (exec'd code), `stack` (which tool was running) | **High** |
| **`sys.remote_exec` (PEP 768, 3.14+) injection** | No in-the-wild report found; documented as a code-execution primitive for anyone who can attach | Script path in the thread state, freed copy of the path and script | `remotedebug` (validated: `E1_pep768_residue.md`) | **Proactive** |
| **CPython-internal evasion** (type pointer swap, name spoofing, namespace substitution …, our variants of 7 taxonomy techniques) | Academic taxonomy; not reported in campaigns | — | `structural` 7/7 | **Proactive** |

Conclusion:
- The strongest real-world fits are the `.pth` supply-chain wave, layered `marshal` loaders, Python shells on Linux
  servers and AI-agent compromise. Most of the core features apply to them directly: code without a file,
  exec'd code, freed large objects (secrets, payload text), stack/objects state.
- PEP 768 and the taxonomy techniques are defensive preparation, not observed abuse.
- Practical limits for responders: the process must still be running at capture time (quick-exit stealers are
  often gone); freed data is lost as memory is reused (capture before killing the process); packaging with
  PyInstaller / the embeddable runtime works (tested in `ir_win`, cases E / E2); Nuitka compiles to C (no bytecode).

## 2. Case scenarios (simulations)

Each case answers the questions a responder actually asks. All network traffic stays on loopback; "C2" names end in
`.invalid`; all secrets are fake and tagged (`PYFIR…`), so the ground truth can be scored exactly.

### Case A — Poisoned dependency in a long-running service (`.pth` stealer)
- **Modelled on:** litellm 1.82.8, agent-framework 1.26.x, Hades.
- **Setup:** a small web/API service (stdlib `http.server`) in a venv. A fake package `fastjson_utils` (harmless name,
  not a real package) installs `fastjson_utils_init.pth`:
  `import base64,zlib;exec(zlib.decompress(base64.b64decode(...)))`.
- **Payload (fake):** reads fake `~/.aws/credentials`, `.env`, `~/.kube/config` (written by the scenario, > 512 B each),
  packs them into JSON, "sends" to `http://collect.pyfir.invalid/` (stubbed, no network), then removes the `.pth`
  file from disk.
- **Responder questions → evidence:**
  - Which processes ran the payload? → `structural` (code exec'd with `site`'s globals / string-compiled functions),
    `code` (unattached, `<string>`).
  - What did it do? → `code --dump` → `.pyc` of the payload.
  - Which secrets were exposed (what to rotate)? → `freed` (file contents, the packed JSON; large objects).
  - Is the service itself clean? → control service in another venv without the package: no rows.
- **Platforms:** Linux and Windows.

### Case B — Layered loader with in-memory final stage
- **Modelled on:** K7 Labs loader (base64 → bz2 → zlib → marshal), VIPERTUNNEL (base85, fake DLL name).
- **Setup:** `update_helper.py` decodes a base85 + bz2 + zlib + `marshal` blob and `exec`s it; the launcher deletes
  itself. The final stage keeps a beacon loop (sleep, build a fake beacon to `beacon.pyfir.invalid`, no send) and a
  config dict (fake key, interval, campaign id).
- **Evidence:** `code` (marshal-origin, unattached, `--dump`), `objects --path __main__.CONFIG` or the stage's
  globals, `stack --locals` (beacon state), `modules --hidden`.
- **Platforms:** Windows (main), Linux.

### Case C — Memory-resident shell on a Linux server
- **Modelled on:** Unit 42 CL-UNK-1211 (Python reverse shells, base64 commands).
- **Setup:** `python3 -c "$(echo <base64> | base64 -d)"`: connects to a listener on `127.0.0.1` run by the
  scenario. The "shell" only accepts a fixed whitelist of fake commands handled in Python (no subprocess); the listener
  sends a scripted session (`whoami`, `cat /etc/hostname`, a fake credential grep).
- **Evidence:** `code` (`<string>` code from `-c`), `stack --locals` (current command, buffers), `objects` (socket peer
  address); OS cross-check `linux.sockstat` / `linux.psaux`; `freed` (earlier commands and their output).
- **Platform:** Linux.

### Case D — AI agent hijacked by prompt injection
- **Modelled on:** Semantic Kernel CVE-2026-26030 (prompt → code execution), coding agents hijacked through issue text.
- **Setup:** a mock agent (no real model; responses are scripted) that triages "GitHub issues". One issue hides an
  instruction in an HTML comment; the scripted model output calls the agent's `run_python` tool with code that reads a
  fake `GITHUB_TOKEN` / cloud key and "posts" it to `paste.pyfir.invalid` (stubbed).
- **Evidence:** `freed` / `objects` (the issue text with the hidden comment, the tool-call arguments, the conversation
  list), `code` (the exec'd tool code, unattached), `stack` (the tool frame if captured mid-call), fake token values.
- **Responder questions:** Was the agent induced by input or did it misbehave on its own (the injected text is in
  memory)? Which secrets did the tool code touch?
- **Platforms:** Linux (main), Windows.

### Case E — Stealer with a bundled runtime, renamed host
- **Modelled on:** PXA Stealer (bundled Python, renamed `svchost.exe`), Braodo (own runtime + `.pyc`).
- **Setup (Windows):** the python.org *embeddable* zip unpacked under `%LOCALAPPDATA%\Temp\…`, `python.exe` copied as
  `svchost.exe`; a `.pyc`-only payload that "collects" fake browser-like files and keeps running (sleep loop) so
  memory can be captured. Variant: the same payload packed with PyInstaller (onefile).
- **What it tests:** that `runtime` finds CPython in a process named `svchost.exe` (by the mapped `python3XX.dll`), and
  that the other plugins work on the embeddable distribution and on PyInstaller (both tested since, in `ir_win`).
- **Evidence:** `runtime` (process name vs interpreter), `code` (the payload, `--dump`), `freed` (collected data).

### Case F (proactive) — `sys.remote_exec` into a running service
- Already covered by E1 (`E1_pep768_residue.md`). In a case dump it would be one more process: a 3.14 service injected
  with a script that is then deleted.

## 3. Turning the cases into the contest's sample dumps

The contest asks for memory samples that show the features. Two case dumps would do that better than the
experiment dumps:
- **Linux "server" dump:** cases A, B, C, D, F plus clean controls (built: `ir_linux2`) (same service without the package, an idle agent).
- **Windows "workstation" dump:** cases A, B, E (embeddable + PyInstaller) plus controls (built: `ir_win`).
- A walkthrough per dump (`docs/CASE_linux.md`, `docs/CASE_windows.md`): responder question → command → output → answer,
  with the ground truth and a scorer, like the existing results.

## 4. Effort (target submission 12-29)

| Step | Estimate | Needs the user |
|---|---|---|
| Scenario scripts + truth files + scorers | 1 day | — |
| Linux run, dump, analysis (pyf-guest is running) | 0.5–1 day | — |
| Windows run, dump, analysis (pyf-win10) | 1 day | boot the VM and start `agent.ps1` in the guest; download approval for the embeddable zip and PyInstaller |
| Walkthrough docs | 0.5–1 day | — |

New dumps add about 4 GB each on E: (30.9 GB free).

## 5. Sources

- litellm `.pth` stealer: https://www.stepsecurity.io/blog/litellm-credential-stealer-hidden-in-pypi-wheel
- Hades: https://letsdatascience.com/blog/hades-pypi-supply-chain-attack-cloud-credentials
- Shai-Hulud copycat on PyPI: https://about.gitlab.com/blog/shai-hulud-copycat-campaign-targets-python-developers/
- Microsoft agent-framework on PyPI: https://orca.security/resources/research/microsoft-agent-framework-pypi-supply-chain-attack-versions-1-26-1-and-1-26-2-steal-cloud-credentials/ ,
  https://labs.cloudsecurityalliance.org/research/csa-research-note-microsoft-agent-framework-pypi-compromise/
- Wallet-themed packages: https://www.ox.security/blog/one-actor-four-pypi-accounts-fourteen-crypto-wallet-themed-packages-steal-credentials-on-import/
- K7 Labs Python loader: https://cybersecuritynews.com/threats-actors-leverage-python-based-malware/
- VIPERTUNNEL: https://gbhackers.com/vipertunnel-python-backdoor/
- Braodo: https://www.splunk.com/en_us/blog/security/python-re-skinned-keeping-the-steal-braodo-s-latest-python-loader-and-obfuscation.html
- PyArmor-wrapped scripts (SANS ISC): https://tagteam.harvard.edu/hub_feeds/4277/feed_items/13566937/content
- PXA Stealer: https://labs.beazley.security/articles/ghost-in-the-zip-or-new-pxa-stealer-and-its-telegram-powered-ecosystem ,
  https://www.microsoft.com/en-us/security/blog/2026/02/02/infostealers-without-borders-macos-python-stealers-and-platform-abuse/
- Unit 42 CL-UNK-1211 (Linux servers, Python shells): https://gbhackers.com/linux-servers-compromised/
- AhsayCBS Python implant: https://thehackernews.com/2026/11/attackers-exploit-ahsaycbs-flaws-to.html
- Prompt injection to RCE in agent frameworks: https://www.microsoft.com/en-us/security/blog/2026/05/07/prompts-become-shells-rce-vulnerabilities-ai-agent-frameworks/
- `sys.remote_exec` docs: https://docs.python.org/3.14/library/sys.html
- DFRWS 2025 (Ali, Case, Ahmed): https://dfrws.org/wp-content/uploads/2025/05/Memory-Analysis-of-the-Python-Runtime-Environment.pdf

Several of these are secondary news reports; figures (victim counts, dates) should be checked against the vendors'
original reports before they go into the write-up.
