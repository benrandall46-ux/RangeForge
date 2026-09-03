# Authoring a plugin

A plugin is a folder under `plugins/` with a `tool.json` manifest and the script or
binary it runs. No C# and no rebuild — the shell discovers it on startup. This is how
you fold in your own Python scripts now and port them to C++ later while keeping the
Python original.

## Manifest fields

| Field | Meaning |
|---|---|
| `id` | Unique stable id (also the SQL/plugin key). |
| `name`, `category`, `description`, `version` | Catalog display. Category: Recon/Network/Web/Credential/PostEx/Utility/Reporting. |
| `runner` | `python` \| `binary` \| `cpp-dll`. |
| `entry` | Script/binary filename, relative to this folder. |
| `defaultExecutor` | `local` or `kali`. |
| `tags` | String array of searchable labels, e.g. `["smb","enum","quick"]`. Shown under the tool name and matched by the search box. |
| `parameters[]` | Inputs; each renders a form control (below). |
| `argTemplate[]` | CLI args; `{{key}}` is replaced by that param's value. |
| `stdinPrompts[]` | Param keys fed to the program's stdin **in order** (for `input()` scripts). |
| `findingRegex` | Optional regex; a match becomes an Info finding. Use named groups. |

## Parameter types → UI control

`Text, Multiline, Number, Bool (checkbox), Choice (dropdown + options[]),
FilePath, Target (the value the scope guard checks), PortSpec, Secret (password box)`.

Exactly one `Target` param per tool is what gets scope-checked before the run.

## Three input styles — all supported

**1. CLI args** (e.g. the port scanner):
```json
"argTemplate": ["--target", "{{target}}", "-p", "{{ports}}"],
"stdinPrompts": []
```

**2. Interactive `input()`** (e.g. the hash cracker) — don't rewrite the script,
just list the answers in prompt order:
```json
"argTemplate": [],
"stdinPrompts": ["algo", "wordlist", "hash"]
```

**3. Hardcoded scripts** — parameterize them once (add argparse), then use style 1.
Your `arp_scan.py` / `file_downloader.py` are good candidates.

## Where scripts run

- **Local:** the shell runs `python <entry> …` from the plugin folder.
- **Kali:** the shell runs `python3 <RemotePluginRoot>/<id>/<entry> …` over SSH.
  Deploy scripts to that folder on Kali (a one-command `scp`/rsync step; a built-in
  “deploy” action is on the roadmap).

## C++ native modules (`runner: cpp-dll`)

Port a Python tool to C++ and keep the same UI. Export one function:

```c
__declspec(dllexport) const char* rangeforge_run(const char* jsonArgs);
```

It receives the form values as a UTF-8 JSON string and returns UTF-8 text. Set the
manifest `runner` to `cpp-dll`, `entry` to the `.dll`, and `export` to the function name.
`cpp-dll` tools run **in-process (local, x64)** — they ignore the executor.

Build a Windows x64 DLL on Kali (mingw): `x86_64-w64-mingw32-gcc -shared -o mod.dll module.c`
or with MSVC: `cl /LD module.c /Fe:mod.dll`. See `plugins/cppdemo/`.

## Included examples

- `plugins/portscan` — threaded TCP scanner (CLI-arg style).
- `plugins/hashcrack` — dictionary hash cracker (stdin/`input()` style).
- `plugins/cppdemo` — native C module via the `cpp-dll` runner.
- Built-in (C#): **Nmap Scan** (`-T0..-T5`), **Web Scanner (OWASP)**, **Network Sweep**.
