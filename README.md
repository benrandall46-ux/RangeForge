# RangeForge

All-in-one offensive-security toolkit / orchestrator for **authorized** lab and
engagement use (internal labs, TryHackMe, OSCP, Hacker101, approved bug-bounty
vendors). WPF/.NET 8 shell that hosts pluggable tools and runs them locally or on a
remote Kali box over SSH, gated by an editable scope allowlist, with results stored
in MS SQL and turned into reports.

> **Authorized use only.** Every run passes a scope check. You are responsible for
> staying in scope and for how the tooling is used.

## Highlights

- **Tool orchestration** — built-ins (nmap, web scanner, network sweep, AutoRecon,
  OpenVAS/GVM) plus hot-discovered Python/binary plugins, run Local or on Kali over SSH.
- **Scope guard** — fail-closed allowlist checked before every run.
- **Recon pipelines** — Web Recon (subfinder → httpx → nuclei → screenshots) and Network Sweep.
- **GPU-accelerated cracking** — hashcat/john with **GPU detection and per-device selection**
  (Settings ▸ GPU acceleration; CUDA-aware `hashcat -d`). Local cracking needs `hashcat.exe` on PATH.
- **Reporting** — findings stored in SQL; engagement-wide OSCP reports in **HTML, PDF, and native
  Word (.docx)** with heading styles, a table of contents, page numbers, and embedded evidence.
- **OSINT suite** — passive, scope-exempt open-source intel: IP/domain/DNS/RDAP, crt.sh subdomains,
  Wayback URLs, Google dorks, free Shodan-InternetDB exposure, email breach/account discovery
  (Holehe), theHarvester, Maigret, exiftool metadata, crypto/ASN/GeoIP/phone — plus a Maltego-style
  **entity graph**, a **GeoIP map**, and Maltego CE export.
- **Burp-style toolset** — Proxy, Repeater, Intruder, Decoder, Comparer, Sequencer; plus BeEF hooking.
- **Workspace** — targets, notes, loot (with cross-target search), evidence screenshots, scan
  diffing, engagement export/import, desktop notifications, and SQL-stored wordlists (+ SecLists fetch).

## Solution layout

```
RangeForge.sln
 ├─ src/RangeForge.Core        contracts + models (ITool, ICommandExecutor, ScopeGuard)
 ├─ src/RangeForge.Execution   Local + SSH (Kali) executors
 ├─ src/RangeForge.Data        MS SQL repositories
 ├─ src/RangeForge.Plugins     built-in tools (nmap) + manifest script adapter
 ├─ src/RangeForge.App         WPF shell (Run / Scope / Settings / Docs)
 ├─ plugins/<id>/tool.json     external tools (Python/binary), hot-discovered
 ├─ db/schema.sql              MS SQL schema
 └─ docs/                      design + plugin authoring (shown in the Docs tab)
```

## First run

1. `dotnet build RangeForge.sln`
2. Run **RangeForge.App**.
3. **Settings tab:** enter your SQL Server (`WIN-T4F743BBBRF`), click **Create/Update
   Schema**, then **Test SQL**. Enter the Kali SSH host/user (key auth recommended),
   **Test SSH**, **Save** (secrets are DPAPI-encrypted, never committed).
4. **Scope tab:** pick/seed a profile (e.g. *Internal Lab*, *TryHackMe*), add your
   lab CIDRs, **Set Active**.
5. **Run tab:** pick a tool (e.g. *Nmap Scan* or *Python Port Scanner*), fill the
   auto-generated form, choose **Local** or **Kali (SSH)**, **Run**. Output streams
   live; findings and the full job are saved to SQL.

## Build an installer

```
powershell -ExecutionPolicy Bypass -File installer\build-installer.ps1
```

Publishes a self-contained win-x64 build, bundles `plugins/ docs/ db/`, and compiles a
per-user Inno Setup installer to `dist\RangeForge-Setup-<version>.exe` (installs to
`%LOCALAPPDATA%\RangeForge`, no admin needed). Add `-PfxPath`/`-Thumbprint` to code-sign.

## Security notes

- Rotate the SQL `sa` password; prefer a least-privilege login for the app.
- SSH: use key auth. Private keys are referenced by path, never copied into the DB.
- The scope guard is **fail-closed** — no active profile / no match = the run is blocked.

See [docs/TOOLS.md](docs/TOOLS.md) (every tool & feature mapped to its source),
[docs/DESIGN.md](docs/DESIGN.md) and [docs/PLUGINS.md](docs/PLUGINS.md).
