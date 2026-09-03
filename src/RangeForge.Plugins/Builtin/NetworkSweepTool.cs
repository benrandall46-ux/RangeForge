using System.Text.Json;
using System.Text.RegularExpressions;
using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// "Scan everything" network sweep: host discovery over a CIDR, then nmap service scan,
/// optional NSE vuln scripts, and optional nuclei against discovered web services —
/// all consolidated into one set of findings (grouped by host). Runs the tools on the
/// chosen executor (normally Kali). Authorized targets only; scope-checked before run.
/// </summary>
public sealed class NetworkSweepTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "netsweep",
        Name = "Network Sweep (all-in-one)",
        Category = ToolCategory.Network,
        Description = "Host discovery + service scan + NSE vuln + nuclei, consolidated.",
        Runner = "builtin",
        DefaultExecutor = ExecutorKind.Ssh,
        Tags = new[] { "network", "discovery", "nmap", "nuclei", "vuln", "scan", "sweep" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "target", Label = "Target (CIDR or host)", Type = ParameterType.Target, Required = true,
                Help = "e.g. 192.168.50.0/24 or a single host. Scope-checked." },
        new() { Key = "timing", Label = "Timing (-T)", Type = ParameterType.Choice,
                Options = new[] { "0","1","2","3","4","5" }, Default = "4" },
        new() { Key = "discovery", Label = "Host discovery (-sn ping sweep)", Type = ParameterType.Bool, Default = true },
        new() { Key = "ports", Label = "Ports (blank = top-1000)", Type = ParameterType.PortSpec, Default = "" },
        new() { Key = "serviceScan", Label = "Service/version scan (-sV)", Type = ParameterType.Bool, Default = true },
        new() { Key = "nseVuln", Label = "NSE vuln scripts (--script vuln, slow)", Type = ParameterType.Bool, Default = false },
        new() { Key = "nuclei", Label = "Run nuclei on web services", Type = ParameterType.Bool, Default = false },
        new() { Key = "nucleiSeverity", Label = "nuclei severities", Type = ParameterType.Text, Default = "medium,high,critical" },
    };

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var target = ctx.Target ?? ctx.Get("target");
        if (string.IsNullOrWhiteSpace(target)) { run.Error = "No target."; return run; }
        var t = (ctx.Get("timing") ?? "4").Trim();

        // ---- 1. host discovery ----
        List<string> hosts;
        bool forcedPn = false;
        if (ctx.GetBool("discovery"))
        {
            output.Report("[netsweep] host discovery…");
            var disc = await ctx.Executor.RunAsync($"nmap -sn -T{t} -oG - {target}", null, output, ct);
            hosts = ParseLiveHosts(disc.StdOut);
            output.Report($"[netsweep] {hosts.Count} live host(s): {string.Join(", ", hosts)}");
            if (hosts.Count == 0) { hosts = new() { target }; forcedPn = true; }  // ICMP blocked? scan anyway
        }
        else hosts = new() { target };

        run.Findings.Add(new Finding
        {
            Title = $"{hosts.Count} live host(s) discovered", Severity = Severity.Info,
            Category = "Discovery", Source = "nmap", Target = target,
            Description = string.Join(", ", hosts)
        });

        // ---- 2. service scan (+ optional NSE vuln) ----
        var flags = new List<string> { "nmap", $"-T{t}" };
        if (forcedPn) flags.Add("-Pn");
        var ports = ctx.Get("ports");
        if (!string.IsNullOrWhiteSpace(ports)) flags.Add($"-p {ports}");
        if (ctx.GetBool("serviceScan")) flags.Add("-sV");
        if (ctx.GetBool("nseVuln")) flags.Add("--script vuln");
        flags.AddRange(hosts);

        var scanCmd = string.Join(' ', flags);
        output.Report($"[netsweep] scanning: {scanCmd}");
        var scan = await ctx.Executor.RunAsync(scanCmd, null, output, ct);
        var webServices = ParseNmap(scan.StdOut, run);

        // ---- 3. nuclei on discovered web services ----
        if (ctx.GetBool("nuclei") && webServices.Count > 0)
        {
            var sev = ctx.Get("nucleiSeverity") ?? "medium,high,critical";
            foreach (var url in webServices)
            {
                ct.ThrowIfCancellationRequested();
                output.Report($"[netsweep] nuclei {url}");
                var nu = await ctx.Executor.RunAsync(
                    $"nuclei -u {url} -jsonl -silent -severity {sev} 2>/dev/null", null, output, ct);
                if (nu.StdErr.Contains("not found") || nu.StdOut.Contains("command not found"))
                    output.Report("[netsweep] nuclei not installed on host — skipping.");
                ParseNuclei(nu.StdOut, url, run);
            }
        }

        output.Report($"[netsweep] done — {run.Findings.Count} findings across {hosts.Count} host(s)");
        return run;
    }

    // Host: 192.168.50.1 () Status: Up
    private static List<string> ParseLiveHosts(string grepOutput)
    {
        var hosts = new List<string>();
        foreach (Match m in Regex.Matches(grepOutput, @"Host:\s+(?<ip>\d{1,3}(?:\.\d{1,3}){3}).*Status:\s+Up", RegexOptions.IgnoreCase))
            hosts.Add(m.Groups["ip"].Value);
        return hosts.Distinct().ToList();
    }

    private static readonly Regex HostRx = new(@"^Nmap scan report for (?<h>.+)$", RegexOptions.Compiled);
    private static readonly Regex PortRx = new(@"^(?<port>\d+)\/(?<proto>tcp|udp)\s+open\s+(?<svc>\S+)?\s*(?<ver>.*)$", RegexOptions.Compiled);

    /// <summary>Parses nmap normal output; returns web-service URLs for nuclei.</summary>
    private static List<string> ParseNmap(string stdout, ToolRun run)
    {
        var webUrls = new List<string>();
        string host = "";
        foreach (var raw in stdout.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            var hm = HostRx.Match(line);
            if (hm.Success)
            {
                var h = hm.Groups["h"].Value.Trim();
                var ip = Regex.Match(h, @"\((?<ip>\d{1,3}(?:\.\d{1,3}){3})\)");
                host = ip.Success ? ip.Groups["ip"].Value : h;
                continue;
            }

            var pm = PortRx.Match(line);
            if (pm.Success)
            {
                var port = pm.Groups["port"].Value;
                var proto = pm.Groups["proto"].Value;
                var svc = pm.Groups["svc"].Value;
                var ver = pm.Groups["ver"].Value.Trim();
                run.Findings.Add(new Finding
                {
                    Title = $"{host}: open {proto}/{port} {svc}".Trim(),
                    Severity = Severity.Info, Category = "Open Port", Source = "nmap", Target = host,
                    Description = string.IsNullOrEmpty(ver) ? svc : $"{svc} {ver}",
                    ReproSteps = $"nmap -p {port} -sV {host}"
                });
                if (svc.Contains("http", StringComparison.OrdinalIgnoreCase) ||
                    port is "80" or "443" or "8080" or "8443" or "8000")
                {
                    var scheme = (svc.Contains("https", StringComparison.OrdinalIgnoreCase) || port is "443" or "8443") ? "https" : "http";
                    webUrls.Add($"{scheme}://{host}:{port}");
                }
                continue;
            }

            // NSE vuln script hits
            if (line.Contains("VULNERABLE", StringComparison.OrdinalIgnoreCase) ||
                Regex.IsMatch(line, @"CVE-\d{4}-\d+", RegexOptions.IgnoreCase))
            {
                var cve = Regex.Match(line, @"CVE-\d{4}-\d+", RegexOptions.IgnoreCase);
                run.Findings.Add(new Finding
                {
                    Title = $"{host}: possible vulnerability" + (cve.Success ? $" ({cve.Value})" : ""),
                    Severity = Severity.High, Category = "A06:2021 Vulnerable & Outdated Components",
                    Source = "nmap-nse", Target = host, Description = line.TrimStart('|', '_', ' '),
                    ReproSteps = $"nmap --script vuln {host}"
                });
            }
        }
        return webUrls.Distinct().ToList();
    }

    private static void ParseNuclei(string stdout, string url, ToolRun run)
    {
        foreach (var line in stdout.Split('\n'))
        {
            var s = line.Trim();
            if (s.Length == 0 || s[0] != '{') continue;
            try
            {
                using var doc = JsonDocument.Parse(s);
                var root = doc.RootElement;
                var info = root.TryGetProperty("info", out var inf) ? inf : default;
                var name = info.ValueKind == JsonValueKind.Object && info.TryGetProperty("name", out var nm) ? nm.GetString() : root.GetProperty("template-id").GetString();
                var sev = info.ValueKind == JsonValueKind.Object && info.TryGetProperty("severity", out var sv) ? sv.GetString() : "info";
                var matched = root.TryGetProperty("matched-at", out var ma) ? ma.GetString() : url;
                run.Findings.Add(new Finding
                {
                    Title = $"nuclei: {name}",
                    Severity = sev switch { "critical" => Severity.Critical, "high" => Severity.High, "medium" => Severity.Medium, "low" => Severity.Low, _ => Severity.Info },
                    Category = "nuclei", Source = "nuclei", Target = url,
                    Description = $"Template matched at {matched}",
                    ReproSteps = $"nuclei -u {url} -id <template>"
                });
            }
            catch { /* not a nuclei json line */ }
        }
    }
}
