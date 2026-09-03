# RangeForge — Design Document

> All-in-one offensive-security toolkit / orchestrator for authorized lab and
> engagement use (internal labs, TryHackMe, OSCP, Hacker101, approved bug-bounty
> vendors). WPF/.NET 8 shell that hosts pluggable tools and runs them locally or
> on a remote Kali box over SSH.

**Authorized use only.** Every tool run is gated by an editable *scope profile*.
The operator is responsible for staying in scope. This is a training / prep tool.

---

## 1. Core idea: the shell is an orchestrator, not the scanner

The WPF app never *is* the scanner. It:

1. Lets you pick a **tool** (built-in C#, wrapped binary like `nmap`, or a Python/C++ script).
2. Auto-generates an **input form** from that tool's declared parameters.
3. Checks the target against the **active scope profile**.
4. Runs the tool on an **execution target** — Local (Windows) or Remote (Kali/SSH).
5. Streams live output, parses **findings**, stores everything in **MS SQL**.
6. Generates a **report** (HTML → PDF) with reproduction steps + evidence.

This mirrors how a real red-team console works: operator UI separate from the box
doing the work.

```
        WPF Shell (Windows)
   ┌───────────────────────────┐
   │  Tool picker + auto-form  │
   │  Scope guard              │
   │  Live output / findings   │
   │  Report + docs center     │
   └───────────┬───────────────┘
               │ ICommandExecutor
        ┌──────┴───────┐
        ▼              ▼
  LocalExecutor   SshExecutor ──► Kali (nmap, nuclei, scapy, ...)
        │              │
        └──────┬───────┘
               ▼
         MS SQL (jobs, findings, evidence, reports)
```

## 2. Projects

| Project | Target | Purpose |
|---|---|---|
| `RangeForge.Core` | net8.0 | Models + interfaces (no UI/infra deps) |
| `RangeForge.Execution` | net8.0 | `ICommandExecutor`: Local + SSH (SSH.NET) |
| `RangeForge.Data` | net8.0 | MS SQL repository (Microsoft.Data.SqlClient) |
| `RangeForge.Plugins` | net8.0 | Built-in tools (nmap, script adapter, OWASP) |
| `RangeForge.App` | net8.0-windows | WPF shell (MVVM) |
| `plugins/` | — | External tool manifests + scripts (hot-add) |

## 3. The plugin contract — one shape for everything

Everything a user can run implements `ITool` **or** ships as a JSON manifest that a
generic adapter turns into an `ITool`. This is what makes "add my scripts later"
and "port to C++ but keep Python" work: a Python script, a native C++ DLL, and a
wrapped `nmap` all *declare themselves the same way*.

### `ITool` (see `RangeForge.Core/Abstractions/ITool.cs`)
- `ToolMetadata Metadata` — id, name, category, description, default executor.
- `IReadOnlyList<ToolParameter> Parameters` — drives the auto-generated form.
- `Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)`.

### `ToolParameter` types (drive the UI control that renders)
`Text, Number, Bool, Choice (dropdown), FilePath, Target, PortSpec, Multiline, Secret`.
Each has: key, label, help, required, default, and (for Choice) options.

### Manifest-based tools (`plugins/<name>/tool.json`)
A Python or binary tool needs no C# — just a manifest the `ScriptToolAdapter` reads:

```jsonc
{
  "id": "portscan",
  "name": "Python Port Scanner",
  "category": "Recon",
  "runner": "python",              // python | binary | cpp-dll
  "entry": "portscan.py",          // relative to manifest folder
  "defaultExecutor": "kali",       // local | kali
  "parameters": [
    { "key": "target", "type": "Target", "label": "Target IP", "required": true },
    { "key": "ports",  "type": "PortSpec", "label": "Ports", "default": "1-1024" },
    { "key": "timeout","type": "Number", "label": "Timeout (s)", "default": 0.5 }
  ],
  // How params become the command line. {{key}} is substituted; stdinPrompts
  // feeds interactive input() scripts without editing them.
  "argTemplate": ["--target", "{{target}}", "-p", "{{ports}}"],
  "stdinPrompts": [],              // for scripts that use input()
  "findingRegex": "Open Ports are:\\s*\\[(?<ports>[^\\]]*)\\]"
}
```

Three ways a tool provides parameters, all handled:
- **CLI args** (`portscan`, `wordlist_gen`) → `argTemplate`.
- **Interactive `input()`** (`hash_crack`, `ssh_brute`) → `stdinPrompts` feeds answers in order.
- **Hardcoded** (`arp_scan`, `file_downloader`) → adapter can template the file or pass args once parameterized.

## 4. Findings model (unified across engines)

Custom OWASP checks **and** ZAP **and** nuclei all normalize into one `Finding`, so a
single report can cross-reference them.

```
Finding { Id, JobId, Title, Severity(Info..Critical), Category(e.g. "A03:Injection"),
          Target, Evidence[], Request, Response, ReproSteps, Cvss?, Source(engine) }
```

## 5. Scope enforcement (editable in the UI)

`ScopeProfile { Name, Entries[] }` where each entry is a CIDR or domain glob.
Before ANY run: resolve the tool's target param, match against the **active**
profile; no match → hard-block with a clear message. Profiles: Internal Lab, THM,
OSCP, Hacker101, <vendor>. Fully editable on the Scope screen.

## 6. Secrets

Connection string + SSH creds live in `appsettings.local.json` (gitignored),
encrypted at rest with Windows DPAPI (`ProtectedData`). Nothing sensitive is committed.
Rotate the SQL `sa` password; app uses a least-privilege login where possible.

## 7. Roadmap

- **Phase 1 (foundation):** solution + Core contracts + Local/SSH executors + MS SQL
  schema + scope guard + **nmap plugin** + **script adapter** running your 8 Python
  tools + HTML report. ← *building now*
- **Phase 2 (web):** crawler + custom OWASP Top 10 checks (selectable) + ZAP
  orchestration, tested against DVWA.
- **Phase 3 (network-wide):** nuclei templates + NSE + "scan everything" host sweep +
  consolidated report.
- **Phase 4 (polish):** documentation center, C++ module runner (P/Invoke), scheduled
  jobs, report templates, export.
