namespace RangeForge.App.Services;

public sealed record HelpTopic(string Title, string Body);

/// <summary>Built-in help text shown by the Help window — one topic per tab/tool/concept.</summary>
public static class HelpContent
{
    public static readonly List<HelpTopic> Topics = new()
    {
        new("Overview — getting started",
            "RangeForge is an all-in-one offensive-security toolkit for AUTHORIZED lab and\n" +
            "engagement use. Typical first run:\n" +
            "  1. Settings — enter your SQL server, click Create/Update Schema, Test SQL.\n" +
            "  2. Settings — add your SSH/WinRM hosts (Kali etc.), Test, Save.\n" +
            "  3. Scope — pick/seed a profile and Set Active. Every run is scope-checked.\n" +
            "  4. Run — pick a tool, fill the form, choose where to run it, and Run.\n\n" +
            "The header shows SQL status and the active scope profile. Nothing that targets a\n" +
            "host runs unless the target is inside the active scope profile."),

        new("Dashboard",
            "At-a-glance overview: number of targets, findings by severity, total findings, active\n" +
            "listeners (and how many connected), hooked browsers, and wordlists — plus a recent-jobs\n" +
            "table. Refresh re-queries. Populated once SQL is connected."),

        new("Credential Spray / Brute (tool)",
            "Test credentials against a service with hydra (ssh/ftp/rdp/mysql) or crackmapexec\n" +
            "(smb/winrm). Provide a single user/pass or SQL wordlists (auto-deployed). Valid logins\n" +
            "become High findings and are auto-looted to the matching target. Scope-checked; run on\n" +
            "Kali. Authorized targets only."),

        new("Auto-loot",
            "After any run, credentials in the results (cracked hashes from hashcat/john, valid logins\n" +
            "from credential spraying) are automatically saved to the matching target's Loot table\n" +
            "(deduped), so proof collects itself as you work."),

        new("Run — running tools",
            "The Run tab lists every tool: built-ins (nmap, web scanner, network sweep, GVM)\n" +
            "and your imported plugins. Search by name/tag/category and group by category.\n\n" +
            "Select a tool -> a form is generated from its parameters. Choose 'Run on' (Local,\n" +
            "or one of your SSH/WinRM hosts) and press Run. Output streams live; findings appear\n" +
            "in the grid and are saved to SQL. Use the Report button for an HTML report.\n\n" +
            "Buttons: + Add (import a script as a tool), Edit (change a plugin), Reload, Folder."),

        new("Executors — Local / SSH / WinRM",
            "A tool runs on an 'executor':\n" +
            "  Local  — the Windows machine RangeForge runs on.\n" +
            "  SSH    — a Linux box (e.g. Kali) over SSH. Scans/tools that need Linux run here.\n" +
            "  WinRM  — a Windows target over PowerShell remoting.\n\n" +
            "Configure hosts in Settings. The 'Run on' dropdown on the Run tab picks the target.\n" +
            "Python plugins are auto-deployed to SSH hosts under ~/rangeforge before running."),

        new("Nmap Scan (tool)",
            "Wraps nmap. Set the target (scope-checked), timing -T0..-T5 (slow/stealthy .. fast),\n" +
            "port spec (80,443 / 1-1024 / - for all), and toggles for -sV (service/version),\n" +
            "-O (OS), -sC (default scripts). Open ports are parsed into findings. Usually run on\n" +
            "a Kali SSH host."),

        new("Web Scanner (OWASP) (tool)",
            "Crawls a target website and runs selectable OWASP Top 10 checks: A01 access control\n" +
            "(forced browse, methods), A02 crypto/TLS, A03 XSS + SQLi, A05 headers/cookies/dir-\n" +
            "listing, A06 banner, A07 auth, A08 SRI, A10 SSRF/open-redirect. Optional 'Also run\n" +
            "ZAP' drives an OWASP ZAP instance as a second engine. Give a session cookie to scan\n" +
            "authenticated pages (e.g. DVWA: PHPSESSID=...; security=low)."),

        new("Network Sweep (tool)",
            "'Scan everything' for a CIDR/host: nmap -sn host discovery -> nmap -sV service scan\n" +
            "-> optional NSE --script vuln -> optional nuclei on discovered web services. All\n" +
            "results are consolidated into findings grouped by host. Run on Kali. (Install nuclei\n" +
            "on the host to enable that phase.)"),

        new("Web Recon (bounty) (tool)",
            "Bug-bounty pipeline (run on Kali): subfinder enumerates subdomains -> filtered to your\n" +
            "in-scope patterns -> httpx probes live web hosts (status/title/tech) -> nuclei scans them\n" +
            "-> optional gowitness screenshots. Findings (live assets + nuclei) are consolidated. It\n" +
            "degrades gracefully if a ProjectDiscovery tool isn't installed. Pair with Scope -> Import\n" +
            "(paste) to load a program's scope, and the tool's scope-filter to drop out-of-scope hosts."),

        new("Scope",
            "(also) Import (paste) lets you paste a whole program scope at once — one item per line,\n" +
            "CIDRs become 'cidr', domains/wildcards become 'domain'. See the main Scope topic."),

        new("Hashcat / John (tool)",
            "Dictionary-crack hashes on Kali. Paste hashes (one per line), pick the hash type\n" +
            "(hashcat -m mode), choose a SQL wordlist (auto-deployed to the host), optionally a rules\n" +
            "file, and hashcat or john as the engine. Cracked hashes come back as findings\n" +
            "(Cracked: <plaintext>). Needs hashcat/john on the host (Kali has both).\n\n" +
            "GPU: choose specific cards under Settings ▸ GPU acceleration and hashcat runs on just\n" +
            "those (hashcat -d); the coarse auto/GPU/CPU box applies only when nothing is selected."),

        new("AutoRecon (tool)",
            "One-command enumeration of a single host: nmap -sV finds services, then per service\n" +
            "it runs the right enum — web (whatweb, gobuster/ffuf dir brute, optional nikto), SMB\n" +
            "(smbclient shares + enum4linux), FTP (anonymous check) — all consolidated into findings.\n" +
            "Run on Kali. Set the active target first and it pre-fills. Findings roll up into that\n" +
            "target's workspace. Needs the underlying tools on the host (Kali has most)."),

        new("AutoRecon range (tool)",
            "Runs AutoRecon across a whole CIDR/range: nmap -sn discovers live hosts, then the full\n" +
            "per-host AutoRecon enumeration runs on each (capped by Max hosts). Findings consolidate\n" +
            "and roll up to the matching target workspaces. Scope-checked on the range's network."),

        new("Evidence / screenshots",
            "On the Targets tab, '📷 Capture' grabs a screenshot (window minimizes briefly) and '🖼 Add\n" +
            "image' imports a file; each is captioned and attached to the selected target. Evidence is\n" +
            "embedded (as images) in that target's section of the OSCP report — your proof travels with\n" +
            "the report."),

        new("OpenVAS / GVM Scan (tool)",
            "Runs an authenticated vulnerability scan via a Greenbone/GVM appliance over GMP\n" +
            "(TLS, port 9390) and imports CVSS-scored findings. The GVM engine must run on a\n" +
            "Linux box — see the GVM page in the Docs tab for full setup (gvm-setup + a socat\n" +
            "TLS bridge). Fill GVM host/port/user/password and the target."),

        new("Scope",
            "Scope profiles are allowlists of CIDRs and domains. Before ANY tool run, the target\n" +
            "is checked against the ACTIVE profile; no match = the run is blocked. Create profiles\n" +
            "(Internal Lab, TryHackMe, OSCP, a bug-bounty vendor...), add entries, and Set Active.\n" +
            "This is your guardrail against hitting out-of-scope hosts."),

        new("Settings",
            "SQL: server, database, user/password (or Windows auth). Create/Update Schema builds\n" +
            "the tables; Test SQL verifies. Secrets are DPAPI-encrypted locally, never committed.\n\n" +
            "SSH/WinRM hosts: add each host (Kind ssh/winrm, auth key/password), Test, Deploy\n" +
            "Plugins (push scripts to an SSH host). Updates: point at a version manifest to check\n" +
            "for new builds.\n\n" +
            "GPU acceleration: pick a host and 'Detect GPUs' to list CUDA/OpenCL devices, then tick\n" +
            "one or more to use for GPU-capable tools (hashcat). Detection uses the CUDA backend so\n" +
            "device IDs line up with your physical cards; leave all unticked to auto-use every device.\n" +
            "Note: cracking on Local needs hashcat.exe on your Windows PATH.\n\n" +
            "OSINT API keys (optional): all OSINT tools work with no keys; free-tier keys (numverify, " +
            "Shodan, Censys) unlock extra sources and are stored DPAPI-encrypted."),

        new("OSINT (open-source intelligence)",
            "A whole category of passive OSINT tools (Run tab, category 'Osint'). They query public/\n" +
            "third-party data — never scanning the target — and are exempt from the scope allowlist\n" +
            "(legal on any public target), while still logging to SQL.\n\n" +
            "Local (no setup): IP Intelligence (geo/ISP/ASN/reverse-DNS/abuse + free Shodan-InternetDB\n" +
            "exposure), Domain Intelligence (DNS/RDAP/crt.sh subdomains), Wayback URLs, Google Dork\n" +
            "generator, Email Breach check, Crypto address, ASN->IP ranges, GeoIP batch, Phone lookup.\n" +
            "On Kali: Holehe (email->accounts), theHarvester, Maigret (username->profiles), exiftool\n" +
            "metadata. Install: pipx install holehe maigret; apt install theharvester libimage-exiftool-perl.\n\n" +
            "OSINT tab: turn everything collected into a Maltego-style entity graph, a GeoIP world map,\n" +
            "or a Maltego CE import CSV."),

        new("OSINT — IP & network",
            "IP Intelligence (ip-intel): geolocation, ISP, ASN, reverse DNS, abuse contact, plus a free\n" +
            "Shodan-InternetDB exposure view (open ports / known CVEs) for any public IP — no key, no scan.\n" +
            "ASN → IP Ranges (asn-ranges): the holder and every announced prefix for an ASN, or the ASN\n" +
            "behind an IP (RIPEstat). GeoIP Batch (geoip-batch): geolocate a whole list of IPs/hosts at\n" +
            "once — it feeds the GeoIP map on the OSINT tab."),

        new("OSINT — domain & web",
            "Domain Intelligence (domain-intel): full DNS records (A/AAAA/MX/NS/TXT/SOA/CNAME), WHOIS/RDAP\n" +
            "registration (registrar, dates, nameservers), and certificate-transparency subdomains (crt.sh).\n" +
            "Wayback / Archived URLs (wayback-urls): historical URLs for a domain and its subdomains from\n" +
            "the Internet Archive. Google Dork Generator (dork-generator): ready-to-click dork searches\n" +
            "grouped by intent — files, index listings, logins, config/secrets, subdomains, leaks."),

        new("OSINT — people, email & accounts",
            "Email → Accounts (holehe, runs on Kali): which of 100+ sites an email is registered on — ideal\n" +
            "for recovering your own forgotten accounts. Username → Profiles (maigret, Kali): profiles for a\n" +
            "username across many sites. Email / Host Harvest (theHarvester, Kali): emails and hosts for a\n" +
            "domain from free sources. Email Breach Check (breach-check): which known breaches an email\n" +
            "appears in (XposedOrNot, no key). Install on Kali: pipx install holehe maigret; apt install\n" +
            "theharvester."),

        new("OSINT — data lookups",
            "Crypto Address (crypto-address): balance and transaction history for a Bitcoin or Ethereum\n" +
            "address (public explorers, no key). Phone Number Lookup (phone-lookup): country from the\n" +
            "dialing code with no key; add a free numverify key in Settings for carrier and line type.\n" +
            "Document Metadata (doc-metadata, Kali): downloads a public PDF/Office/image and extracts\n" +
            "author, software and GPS coordinates via exiftool."),

        new("OSINT — entity graph, map & Maltego",
            "On the OSINT tab (after running any OSINT tools): Entity Graph draws a Maltego-style pan/zoom\n" +
            "graph of every entity (domains, subdomains, IPs, ASNs, emails, CVEs) and how they connect;\n" +
            "GeoIP Map plots every geolocated host on a world map; Export Maltego CSV writes an entities\n" +
            "file to import into Maltego CE. All read every OSINT finding collected so far and open in\n" +
            "your browser. Optional API keys (numverify/Shodan/Censys) live in Settings, DPAPI-encrypted."),

        new("GPU acceleration",
            "Settings ▸ GPU acceleration: pick a host and 'Detect GPUs' to list CUDA/OpenCL devices, then\n" +
            "tick one or more to use for GPU-capable tools (hashcat). Detection uses the CUDA backend so\n" +
            "device IDs match your physical cards; the selection becomes 'hashcat -d'. Leave all unticked\n" +
            "to auto-use every device. Cracking on Local needs hashcat.exe on your Windows PATH."),

        new("Desktop notifications",
            "RangeForge raises a Windows tray toast on key events: a listener receiving a connection, a\n" +
            "browser being hooked (BeEF), a Critical/High finding after a run, and completed nmap or\n" +
            "engagement imports. No setup — it uses the app's own tray icon and fails silently if the\n" +
            "tray is unavailable."),

        new("Engagement export / import",
            "Targets tab: 'Export engagement' writes all targets, notes, loot, evidence and findings to a\n" +
            "JSON bundle; 'Import engagement' adds a bundle into the current database (existing data is\n" +
            "kept). Use it to carry an engagement between machines."),

        new("Scan diff & import (History)",
            "History tab: select exactly two jobs (Ctrl+click) and 'Diff 2 selected' to compare their\n" +
            "findings — what's new or changed — as an HTML report. 'Import nmap XML' pulls nmap/masscan\n" +
            "-oX results in as open-port findings and auto-creates any new targets."),

        new("Kali Toolkit — guided terminal",
            "A hands-on, teaching terminal into your Kali SSH host for tools RangeForge intentionally does\n" +
            "NOT automate — it guides, you drive. Pick a tool on the left (sqlmap, Responder, impacket,\n" +
            "dnsrecon, BloodHound, Empire, Metasploit) to\n" +
            "read a short how-to with click-to-load example commands; the right side is a live shell to your\n" +
            "Kali box. Choose the host, Connect, click a command to load it, edit the placeholders (TARGET,\n" +
            "DOMAIN, DC_IP), then press Enter. Ctrl+C interrupts a running tool. Everything you run is your\n" +
            "responsibility and must be in scope — sqlmap/Responder/impacket are for authorized lab use only.\n" +
            "Install hints: sqlmap/Responder are preinstalled on Kali; impacket ships as impacket-<tool>."),

        new("Docs",
            "Indexes documentation from the repo docs/ folder plus any folders you add. Search by\n" +
            "name OR contents, edit in place and Save, right-click to rename/delete/assign group/\n" +
            "edit tags (groups + tags persist in SQL), and bulk-select for delete/group/tag."),

        new("Wordlists",
            "Store wordlists in SQL. Import a file, Export back to disk, Deploy to a host (SFTP to\n" +
            "~/rangeforge/wordlists), or Delete. 'Fetch SecLists' downloads a curated set of common\n" +
            "SecLists wordlists straight into SQL. Tools with a Wordlist parameter show a dropdown of\n" +
            "these; at run time the list is materialized locally or pushed to the chosen host."),

        new("Repeater",
            "Craft a single HTTP request (method, URL, headers, body) and send it, viewing the\n" +
            "full response. Scope-checked. Send a request here from the Proxy or Site Map, then\n" +
            "-> Intruder to fuzz it, or Save/Load the request as JSON."),

        new("Intruder",
            "HTTP fuzzer. Put the marker token (default FUZZ) anywhere in the URL/headers/body,\n" +
            "pick a SQL wordlist, optional grep-match, threads, and Start. Results grid shows\n" +
            "status/length/ms/hit per payload — sort by length to spot the odd one out. Save/Load\n" +
            "configs as JSON."),

        new("Decoder",
            "Encode/decode text: Base64, URL, Hex, HTML entities, ROT13, and SHA-256. Swap moves\n" +
            "the output back to the input for chaining."),

        new("Comparer",
            "Paste two blobs (A/B) and Compare to get a line-level diff (= same, - only in A,\n" +
            "+ only in B) with a change count. Good for diffing two responses."),

        new("Sequencer",
            "Analyzes token randomness. Point it at a request that returns a token, extract it by\n" +
            "cookie name or body regex, collect N samples, and get Shannon + per-position entropy,\n" +
            "character-set, uniqueness, an effective-bits estimate, and a verdict. The per-position\n" +
            "breakdown shows exactly which characters are random vs fixed/predictable."),

        new("Proxy",
            "Intercepting HTTP/S proxy. Start it, set your browser's proxy to 127.0.0.1:<port>,\n" +
            "and (for HTTPS) Export CA cert and import it into Trusted Root CAs. History shows\n" +
            "captured requests/responses. Toggle Intercept to hold/edit/drop requests; Passive\n" +
            "scan flags issues as you browse; Scope only blocks out-of-scope hosts; Log->SQL\n" +
            "persists history. Send any request -> Repeater or -> Intruder."),

        new("Proxy Rules",
            "Match/replace rules the proxy applies live. Target: ReqUrl, ReqHeader, ReqBody, or\n" +
            "RespBody. Match is a .NET regex; Replace supports $1 backrefs. Apply & Save persists\n" +
            "them. Example: rewrite response content, or spoof a request header value."),

        new("Issues (passive scan)",
            "Findings the Passive scan raises from proxied traffic (no active probing): missing\n" +
            "security headers, insecure cookies, banner/info disclosure, verbose errors, directory\n" +
            "listing, cleartext credentials, and reflected parameters. Deduplicated per host."),

        new("Site Map",
            "A tree of hosts and paths built from proxy traffic as you browse. Endpoints are tagged\n" +
            "with the methods/statuses seen. Rebuild from proxy history, or send a node -> Repeater."),

        new("RMM (managed hosts)",
            "Manage your SSH/WinRM hosts like an RMM. Inventory All collects OS/IP/uptime/mem/disk\n" +
            "into SQL (the grid flags UNREACHABLE / DISK HIGH). Type a command and Run on selected\n" +
            "or Run on ALL to fan it out across hosts, with per-host output."),

        new("History",
            "Every tool run is logged to SQL. Select one or more past jobs and generate a combined\n" +
            "report — HTML or PDF, Standard (full detail) or Executive (summary + critical/high)."),

        new("Scheduler",
            "Schedule a tool to run on an interval. Set up the tool + form + executor on the Run\n" +
            "tab, then here give it a name and interval and Add. A background timer runs due\n" +
            "schedules automatically (results land in History). Enable/Disable, Run now, Delete."),

        new("BeEF (browser hooking)",
            "AUTHORIZED LAB ONLY. Start the hook server (loopback by default; LAN is opt-in), copy\n" +
            "the <script> snippet into a lab page, and browsers that load it appear in the grid.\n" +
            "Select one to see details + its command log, then run modules (alert, cookies,\n" +
            "storage, page recon, geolocation, fetch-internal, screenshot, custom JS). Autorun runs\n" +
            "a payload on each new hook; Report consolidates results. See the BeEF page in Docs."),

        new("Targets — workspaces",
            "A workspace per host/URL. Add a target, Set Active, and it becomes context: the\n" +
            "header shows it, tools pre-fill their Target field with it, and the payload library's\n" +
            "RHOST/TARGET fills in. Per target you get: free-text Notes, a Loot table (creds/hashes/\n" +
            "tokens/notes), a live findings summary (pulled from every scan whose target matches),\n" +
            "and a one-click Report (HTML/PDF) that bundles your notes + all findings for that host\n" +
            "— ideal for OSCP-style per-box writeups. Credential findings auto-loot into the matching\n" +
            "target; '🔎 All loot' searches loot across every target at once."),

        new("Listeners",
            "Start reverse-shell listeners on a Kali host — they run in tmux so they persist and\n" +
            "you can attach for the actual shell. Pick host + port + type (nc, rlwrap nc, pwncat,\n" +
            "msf multi/handler) and Start. The grid auto-refreshes; when a shell connects, Status\n" +
            "shows CONNECTED. Use 'Copy attach cmd' and run 'tmux attach -t <name>' in your terminal\n" +
            "on that host to interact. Stop kills the tmux session. Pairs with the Payloads tab."),

        new("OSCP Report",
            "On the Targets tab, 'OSCP Report' / 'PDF' / 'Word' build an engagement-wide, exam-style\n" +
            "report across ALL targets: executive summary + a table of hosts, then per host —\n" +
            "enumeration (open ports), findings/vulns (by severity with repro), your walkthrough\n" +
            "notes, and a proof/loot table. Light/printable theme. You're prompted for the report\n" +
            "author (saved).\n\n" +
            "'Word' exports a native .docx (real heading styles, a table of contents, page numbers,\n" +
            "and embedded evidence screenshots) — not just HTML renamed. The per-target Report\n" +
            "button (single host) is separate."),

        new("Payloads",
            "A library of common commands with variable substitution. Set LHOST (your attack IP —\n" +
            "click Detect to pull tun0 from a Kali host, or type it), LPORT, and RHOST/Target; the\n" +
            "header shows your current LHOST. Pick a payload (reverse shells, listeners, file\n" +
            "transfer, priv-esc, shell upgrade, target access) to see the filled-in command. Copy\n" +
            "it, or Run on host to execute it on the selected Kali box (e.g. start a listener or\n" +
            "http.server). LHOST/LPORT persist."),

        new("Plugins — adding your own tools",
            "Drop a folder in plugins/<id>/ with a tool.json manifest, or use Run -> + Add to\n" +
            "import a script and auto-detect its parameters. Runners: python, binary, or cpp-dll\n" +
            "(a native C/C++ DLL exporting rangeforge_run). Set tags for search and a default\n" +
            "executor. See the Plugins page in Docs for the manifest format."),
    };

    public static HelpTopic? ForTab(string? tabHeader)
    {
        if (string.IsNullOrWhiteSpace(tabHeader)) return null;
        return Topics.FirstOrDefault(t => t.Title.StartsWith(tabHeader, StringComparison.OrdinalIgnoreCase))
            ?? Topics.FirstOrDefault(t => t.Title.Contains(tabHeader, StringComparison.OrdinalIgnoreCase));
    }
}
