# RangeForge — Testing Status & Backlog

Living record of what has been verified and what still needs a real run, so testing can be picked up
later without re-deriving it. **As of v1.5.0 (2026-09-07).**

## Verification legend
- ✅ **live** — run end-to-end against a real target/host
- 🧪 **parser/unit** — logic unit-tested against sample or real captured data (not a full live run)
- 🖥 **gui-smoke** — UI-automation confirmed the view renders and handlers fire
- 🔨 **build** — compiles + wired into the app, but never executed
- ⬜ **untested** — not exercised at all

Anything below 🔨/⬜ isn't a known defect — it just hasn't been run. Most ⬜ items only need the right
**target or infrastructure** (noted per item), because they share the pipeline already proven ✅.

---

## Proven foundation (the important part)
The core execution pipeline is ✅ **live** (DVWA lab, 2026-09-07):
- Kali Toolkit **terminal** → connect over SSH, run **nmap** and **sqlmap** against DVWA (clean render).
- Native **Nmap** tool (Run tab) → real scan on Kali, findings → grid → SQL (**user-confirmed**).
- **Scope guard** → added a CIDR entry; native tool passed the check.
- **DVWA** deployed rootless (user-space MariaDB + PHP) and proven SQLi-exploitable.

If the pipeline works, the untested tools that use it will work once pointed at a suitable target.

---

## OSINT tools (`src/RangeForge.Plugins/Builtin/*` — category Osint)
| Tool | Status | Notes / what's left |
|---|---|---|
| IP Intelligence | ✅ live | 8.8.8.8 |
| Domain Intelligence | ✅ live | example.com (DNS/RDAP/crt.sh) |
| Wayback URLs | ✅ live | |
| Dork Generator | ✅ live | offline generation |
| ASN → IP Ranges | ✅ live | AS15169, AS13335 (RIPEstat) |
| GeoIP Batch | ✅ live | 8.8.8.8, 1.1.1.1 |
| Email Breach Check | ✅ live | XposedOrNot |
| Crypto Address | ✅ live | BTC genesis addr |
| Phone Lookup | 🧪 parser | local dialing-code map tested; **numverify key path not run live** |
| Holehe (email→accounts) | ✅ live | ran on Kali (venv), real `[+] site` output matches parser — 2026-09-12 |
| theHarvester | ✅ fixed | works in a fresh py3.14 venv `~/rf-harvest` (distro deps were mismatched) — 2026-09-12 |
| Maigret (username→profiles) | ✅ live | ran on Kali; **found a parser bug (progress-bar prefix) — FIXED v1.5.1** |
| Document Metadata (exiftool) | ✅ live | extracted Author/Producer/dates from a public PDF — 2026-09-12 |
| OSINT entity graph | ✅ live | vis-network renders in-browser (nodes colour-coded, edges, legend) — 2026-09-12 |
| GeoIP map | ✅ live | Leaflet + OSM tiles, markers placed at correct coords — 2026-09-12 |
| Maltego CSV export | 🧪 data | content verified; **not imported into Maltego CE** |

---

## Kali Toolkit — guided tools (`GuidedToolDocs.All`)
Doc panels render 🖥 (verified at v1.4.0). The tools themselves:
| Tool | Status | Needs to test live |
|---|---|---|
| sqlmap | ✅ live | (DVWA, via terminal) |
| Responder | 🖥 runs | launches (banner ok); live capture still needs LLMNR traffic on a segment |
| impacket | 🖥 runs | GetUserSPNs usage ok; roasting/secretsdump need an AD/DC |
| dnsrecon | ✅ fixed | works in a py3.12 venv `~/rf-osint312` (py3.14 removed FancyURLopener) — 2026-09-12 |
| BloodHound | ⬜ | `bloodhound-python` not installed; needs AD creds + neo4j + GUI |
| Empire | 🖥 runs | server/client launch ok; full C2 needs a target |
| Metasploit | ✅ live | `msfconsole` search (found ms17_010 modules) + `msfvenom` payload gen — 2026-09-12 |

---

## Native tools (Run tab)
| Tool | Status | Needs to test live |
|---|---|---|
| Nmap Scan | ✅ live | user-confirmed vs DVWA |
| Web Scanner (OWASP) | ⬜ | **easy next: `http://192.168.50.93:8080` (DVWA)** or any web app |
| Network Sweep | ⬜ | a CIDR with live hosts (nuclei optional) |
| AutoRecon / AutoRecon range | ⬜ | a host / CIDR on Kali |
| Web Recon (bounty) | ✅ pipeline | subfinder/httpx/nuclei all work on Kali (real subdomains + httpx probe) — 2026-09-12 |
| OpenVAS / GVM Scan | ⬜ | a Greenbone/GVM appliance (see `docs/GVM.md`) |
| Hashcat / John (crack) | 🔨 | hashes + hashcat/john on the executor (GPU selection 🧪 parser-tested) |
| Credential Spray / Brute | ⬜ | a service (ssh/ftp/rdp/smb) with test accounts |

---

## Burp-style toolset & workspace
| Feature | Status | Needs to test live |
|---|---|---|
| Proxy / Repeater / Intruder | ⬜ | route a browser through the proxy at a web app (DVWA works) |
| Decoder / Comparer / Sequencer | ⬜ | sample inputs / a token endpoint |
| Site Map / Issues (passive scan) | ⬜ | proxy traffic to populate |
| BeEF (browser hooking) | ⬜ | a lab browser to load the hook |
| Targets / loot / evidence | ⬜ | this session; loot auto-capture + cross-target search built |
| Scan diff | 🔨 | two stored jobs to compare |
| Nmap/masscan XML import | 🔨 | an `-oX` file |
| Engagement export/import | 🔨 | a populated DB to bundle |
| Desktop notifications | 🖥 | wired (listener/hook/critical/import); **not observed firing live** |
| Wordlist SecLists fetch | 🔨 | SQL connected + network |

---

## Reports, GPU, infra
| Feature | Status | Notes |
|---|---|---|
| Word (.docx) export | 🧪 | OpenXML schema-validated + sample generated; **not opened in Word by us** |
| HTML / PDF / OSCP reports | ✅ live | generated from sample findings; **PDF via headless Edge** confirmed; executive template filters to Critical/High — 2026-09-12 |
| GPU detection/selection | 🧪 | detector unit-tested (CUDA/OpenCL/nvidia-smi parse); **not run against a real hashcat crack** |
| Launch / GUI | 🖥 | OSINT tab + Kali Toolkit tab render + handlers fire |
| Installer (Inno, per-user) | ✅ | builds + installs; anvil icon embedding verified |
| Defender opt-in (installer task) | 🔨 | wired; **not run through an actual install** |
| `OnLoaded` idempotent guard | 🔨 | shipped v1.4.3; robustness fix |

---

## Known automation caveat (not an app bug)
Driving the **native Run-tab form via UI automation** proved unreliable: touching the form fields with
UIA `SetValue`/synthetic keystrokes under sub-second timing loses the tool selection (`_selectedTool`
reads null at Run). Human-paced use is unaffected — **confirmed working when the user drove the Nmap
tool by hand**. So: use UI-automation for *render/handler* smoke checks, but drive multi-field tool
runs by hand (or via the guided **terminal**, which is fully scriptable).

---

## Suggested next smoke-test session (quick wins first)
1. **Web Scanner (OWASP)** vs DVWA `http://TARGET:8080` — same pipeline as Nmap, high value.
2. **Proxy → Repeater/Intruder** against DVWA (populates Site Map/Issues too).
3. **dnsrecon** guided tool vs any domain (fast).
4. **Hashcat** with a sample NetNTLMv2/NTLM hash + your local GPU (validates GPU selection end-to-end).
5. **Reports**: generate HTML/PDF/OSCP + open the `.docx` in Word.
6. **Metasploit** vs a Metasploitable box (validates the new guided tool live).
7. AD-dependent set (**Responder/impacket/BloodHound/Empire**) once an AD lab exists.
