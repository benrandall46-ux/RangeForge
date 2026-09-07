# RangeForge — Tools, Features & Source Map

A reference that maps every tool and feature to the code that implements it. Paths are relative
to the repo root. Also shown in the in-app **Docs** tab.

> Authorized lab/engagement use only. Active tools are gated by the fail-closed scope guard;
> passive OSINT tools are scope-exempt (see below).

---

## 1. Solution architecture

| Project | Path | Responsibility |
|---|---|---|
| Core | `src/RangeForge.Core` | Contracts + models: `ITool`, `ICommandExecutor`, `ToolMetadata`, `ToolParameter`, `Finding`, `ToolContext`, and the `ScopeGuard`. No I/O. |
| Execution | `src/RangeForge.Execution` | Command executors (`LocalExecutor`, `SshExecutor`, `WinRmExecutor`), the intercepting `Proxy`, and the BeEF-style browser `Hook` server. |
| Data | `src/RangeForge.Data` | SQL Server repositories (jobs, findings, targets, scope, wordlists, assets, schedules, proxy history, BeEF, doc metadata). |
| Plugins | `src/RangeForge.Plugins` | Built-in C# tools (`Builtin/*.cs`), the `ToolRegistry`, and the manifest adapter that loads external `plugins/<id>/tool.json` scripts. |
| App | `src/RangeForge.App` | WPF shell (`MainWindow`), services (`Services/*.cs`), reports, OSINT visualizations. |

**The run pipeline.** Every tool run flows through [`ToolRunner.RunAsync`](../src/RangeForge.App/Services/ToolRunner.cs):
resolve target → **scope gate** (skipped for `Osint` category) → build executor → materialize SQL
wordlists → inject GPU/OSINT-key context → `ITool.ExecuteAsync` → persist job + findings to SQL.

---

## 2. Tool catalog

Every built-in tool implements `ITool` (`src/RangeForge.Core/Abstractions/ITool.cs`) and is registered in
[`ToolRegistry.LoadBuiltins`](../src/RangeForge.Plugins/ToolRegistry.cs). Tools appear on the **Run** tab
grouped by `Category`. "Executor" is the default (Local = the Windows app; SSH = a Kali/remote host).

### Recon
| Id | Name | Executor | Source | What it does |
|---|---|---|---|---|
| `autorecon` | AutoRecon (enumerate host) | SSH | `Builtin/AutoReconTool.cs` | `nmap -sV` then per-service enumeration for one host. |
| `massrecon` | AutoRecon (range) | SSH | `Builtin/MassAutoReconTool.cs` | Host discovery over a CIDR, then AutoRecon per live host. |
| `webrecon` | Web Recon (bounty) | SSH | `Builtin/WebReconTool.cs` | subfinder → httpx → nuclei → gowitness pipeline (ProjectDiscovery). |

### Network
| Id | Name | Executor | Source | What it does |
|---|---|---|---|---|
| `nmap` | Nmap Scan | Local/SSH | `Builtin/NmapTool.cs` | nmap wrapper (timing, port sets, service/NSE options). |
| `netsweep` | Network Sweep | SSH | `Builtin/NetworkSweepTool.cs` | Host discovery + service scan + NSE vuln + optional nuclei, consolidated. |
| `gvm` | OpenVAS / GVM Scan | SSH | `Builtin/GvmScanTool.cs` | Authenticated GVM/Greenbone scan over GMP (see `docs/GVM.md`). |

### Web
| Id | Name | Executor | Source | What it does |
|---|---|---|---|---|
| `webscan` | Web Scanner (OWASP) | Local/SSH | `Builtin/WebScanTool.cs` | Crawl + selectable OWASP Top-10 checks. |

### Credential
| Id | Name | Executor | Source | What it does |
|---|---|---|---|---|
| `hashcat` | Hashcat / John (crack) | SSH | `Builtin/HashcatTool.cs` | Dictionary crack via hashcat/john using a SQL wordlist; **GPU device selection** (see §4). |
| `credspray` | Credential Spray / Brute | SSH | `Builtin/CredSprayTool.cs` | hydra / crackmapexec against a service. |

### OSINT (passive, scope-exempt)
All query third-party/public data — they never touch the target — and are exempt from the scope
allowlist while still logging to SQL. **Local** tools need no setup; **Kali** tools degrade gracefully
if the binary is absent. See §5 for the visualizations they feed.

| Id | Name | Executor | Source | Data source / notes |
|---|---|---|---|---|
| `ip-intel` | IP Intelligence | Local | `Builtin/IpIntelTool.cs` | ipwho.is + Shodan **InternetDB** (free exposure) + RIPEstat abuse + reverse DNS. |
| `domain-intel` | Domain Intelligence | Local | `Builtin/DomainIntelTool.cs` | DNS-over-HTTPS (dns.google) + RDAP (rdap.org) + crt.sh subdomains. |
| `wayback-urls` | Wayback / Archived URLs | Local | `Builtin/WaybackTool.cs` | Internet Archive CDX API. |
| `dork-generator` | Google Dork Generator | Local | `Builtin/DorkGeneratorTool.cs` | Builds categorized Google/Bing/DDG dork URLs (no requests sent). |
| `breach-check` | Email Breach Check | Local | `Builtin/BreachCheckTool.cs` | XposedOrNot (free, no key). |
| `crypto-address` | Crypto Address Lookup | Local | `Builtin/CryptoAddressTool.cs` | blockchain.info (BTC) + Blockchair (ETH). |
| `asn-ranges` | ASN → IP Ranges | Local | `Builtin/AsnRangeTool.cs` | RIPEstat network-info / as-overview / announced-prefixes. |
| `geoip-batch` | GeoIP Batch | Local | `Builtin/GeoIpBatchTool.cs` | ipwho.is for many hosts; feeds the GeoIP map. |
| `phone-lookup` | Phone Number Lookup | Local | `Builtin/PhoneLookupTool.cs` | Dialing-code → country locally; optional numverify key. |
| `holehe` | Email → Accounts (Holehe) | SSH | `Builtin/HoleheTool.cs` | `holehe` — which sites an email is registered on. |
| `theharvester` | Email / Host Harvest | SSH | `Builtin/HarvesterTool.cs` | `theHarvester` free sources. |
| `maigret` | Username → Profiles | SSH | `Builtin/MaigretTool.cs` | `maigret` — profiles across sites. |
| `doc-metadata` | Document Metadata | SSH | `Builtin/MetadataTool.cs` | Downloads a public doc, runs `exiftool` (author/software/GPS). |

`Builtin/OsintHttp.cs` is the shared HTTP helper for the local OSINT tools.

**Kali install for the OSINT + recon binaries:**
```bash
sudo apt install -y theharvester libimage-exiftool-perl && pipx install holehe && pipx install maigret && sudo ln -sf ~/.local/bin/holehe ~/.local/bin/maigret /usr/local/bin/
```

### External plugin tools
Loaded from `plugins/<id>/tool.json` by [`ToolRegistry.LoadFromDirectory`](../src/RangeForge.Plugins/ToolRegistry.cs)
via `ScriptToolAdapter`: `portscan` (Python), `hashcrack` (Python), `cppdemo` (C++ DLL), `arp_spoof` (Python).
Authoring guide: `docs/PLUGINS.md`.

---

## 3. Executors & scope

| Concern | Source | Notes |
|---|---|---|
| Local (Windows) | `Execution/LocalExecutor.cs` | Runs via `cmd.exe /c`. |
| SSH (Kali) | `Execution/SshExecutor.cs` | Non-interactive exec channel — PATH is the system default, so remote tools must be on `/usr/local/bin` or `/usr/bin`. |
| WinRM | `Execution/WinRmExecutor.cs` | Windows remote targets. |
| Executor selection | `Services/ExecutorFactory.cs`, `ToolRunner.BuildExecutor` | "Run on" dropdown → `SshHostConfig`. |
| **Scope guard** | `Core/Scope/ScopeGuard.cs`, `Core/Scope/ScopeProfile.cs` | Fail-closed allowlist checked before every active run. OSINT (`ToolCategory.Osint`) is exempt. |

---

## 4. Cross-cutting features → source

| Feature | Source | Notes |
|---|---|---|
| Dynamic tool forms | `Services/FormBuilder.cs` | Builds the input form from each tool's `ToolParameter` list. |
| Auto-loot | `MainWindow.xaml.cs` `AutoLoot` | Credential findings → the target's loot. |
| **GPU acceleration** | `Services/GpuDetector.cs`, `HashcatTool.cs`, `ToolRunner` (inject), Settings ▸ GPU | Detect CUDA/OpenCL devices; selection → `hashcat -d`. `AppConfig.SelectedGpuIds`. |
| **Desktop notifications** | `Services/Notifier.cs` | Tray toasts on listener connect, new BeEF hook, Critical/High finding, imports. |
| Reports — HTML/PDF | `Services/ReportGenerator.cs`, `Services/PdfExporter.cs` | Standard tool/job reports. |
| Reports — OSCP (HTML) | `Services/OscpReportGenerator.cs` | Engagement-wide exam-style report. |
| Reports — **Word (.docx)** | `Services/DocxReportGenerator.cs` | Native OpenXML: heading styles, TOC, page numbers, embedded evidence. |
| Evidence / screenshots | `Services/EvidenceService.cs` | Capture + attach; embedded in reports. |
| Scan diff | `Services/ScanDiff.cs` | Compare two jobs' findings (History ▸ Diff). |
| Nmap/masscan import | `Services/NmapImporter.cs` | Import `-oX` XML as findings + targets. |
| Engagement export/import | `Services/EngagementIO.cs` | Bundle targets/notes/loot/evidence/findings to move machines. |
| Wordlists | `Data/WordlistRepository.cs`, `Services/WordlistFetcher.cs` | SQL store + curated SecLists fetch. |
| Cross-target loot search | `Data/TargetRepository.SearchLootAsync` | Search loot across all targets. |
| Passive scanner | `Services/PassiveScanner.cs` | Issues derived from proxy traffic (no requests). |
| Intercepting proxy | `Execution/Proxy/ProxyServer.cs`, `CertAuthority.cs` | Repeater/Intruder/Match-Replace. |
| Browser hooking (BeEF-style) | `Execution/Hook/BeefServer.cs` (+ `Beef/`) | Hook lab browsers, run JS, consolidate to report. |
| Token analysis | `Services/SequencerAnalyzer.cs` | Randomness of session tokens. |
| Payloads | `Services/PayloadLibrary.cs` | Reverse-shell / payload templates (LHOST/LPORT). |
| Managed hosts (RMM) | `Services/InventoryService.cs` | Inventory of SSH/WinRM hosts. |
| **Kali Toolkit** (guided terminal) | `Execution/SshShellSession.cs`, `Services/GuidedToolDocs.cs`, MainWindow "Kali Toolkit" tab | A live interactive SSH shell + a teaching doc panel (sqlmap, Responder, impacket, dnsrecon, BloodHound, Empire, Metasploit). RangeForge guides; the operator drives. Add tools by extending `GuidedToolDocs.All`. Full write-ups: `docs/KALI-TOOLKIT.md`. |
| Updates | `Services/Updater.cs` | Check a version manifest. |
| Config + secrets | `Services/AppConfig.cs` | DPAPI-encrypted SQL/SSH/OSINT secrets under `%APPDATA%\RangeForge`. |

---

## 5. OSINT visualizations (the "Maltego-style" layer)

Driven from the **OSINT** tab; they read all OSINT findings via `JobRepository.GetOsintFindingsAsync`.

| Feature | Source | Notes |
|---|---|---|
| Entity graph | `Services/OsintGraph.cs` | Generic pattern extraction (domain/ip/asn/email/netblock/cve/url) → interactive vis-network HTML opened in the browser. Source-host denylist filters providers. |
| Maltego CE export | `OsintGraph.ToMaltegoCsv` | Entities as `MaltegoEntity,Value` CSV — import via Maltego's table import. |
| GeoIP map | `Services/GeoIpMap.cs` | Parses embedded `(lat, lon)` from findings → Leaflet world map. |

---

## 6. Persistence

SQL Server, schema in `db/schema.sql`, opened via `Data/RangeForgeDb.cs`. Repositories in
`Data/Repositories.cs`, `TargetRepository.cs`, `WordlistRepository.cs`, `ScheduleRepository.cs`,
`AssetRepository.cs`, `ProxyHistoryRepository.cs`, `BeefRepository.cs`, `DocMetaRepository.cs`.
Secrets are never stored in SQL — only DPAPI-encrypted in the local `appsettings.local.json`.

---

## 7. Adding a tool

1. **C# built-in:** implement `ITool` in `src/RangeForge.Plugins/Builtin/`, add it to `ToolRegistry.LoadBuiltins`.
   Use `ToolCategory.Osint` to make it passive/scope-exempt.
2. **Script plugin:** drop a `plugins/<id>/tool.json` manifest (+ script) — hot-discovered, no rebuild.
   See `docs/PLUGINS.md`.
3. Add a matching topic to `Services/HelpContent.cs` so it appears in the in-app **Help**.
