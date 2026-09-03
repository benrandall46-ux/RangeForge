using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// Bug-bounty web recon pipeline (run on Kali): subfinder (subdomains) -> httpx (live web
/// hosts) -> nuclei (vulns) -> optional gowitness screenshots. Discovered hosts are filtered
/// by an in-scope pattern list so out-of-scope assets are dropped. Degrades gracefully if a
/// ProjectDiscovery tool isn't installed. Authorized programs/targets only; scope-checked.
/// </summary>
public sealed class WebReconTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "webrecon",
        Name = "Web Recon (bounty)",
        Category = ToolCategory.Recon,
        Description = "subfinder -> httpx -> nuclei -> screenshots, filtered to scope.",
        Runner = "builtin",
        DefaultExecutor = ExecutorKind.Ssh,
        Tags = new[] { "recon", "bounty", "subdomain", "httpx", "nuclei", "web", "subfinder" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "domain", Label = "Root domain", Type = ParameterType.Target, Required = true,
                Help = "e.g. example.com (scope-checked)." },
        new() { Key = "scopeFilter", Label = "In-scope patterns", Type = ParameterType.Text, Default = "",
                Help = "Comma-separated globs, e.g. *.example.com,api.example.com. Blank = keep all subdomains of the root." },
        new() { Key = "maxHosts", Label = "Max hosts", Type = ParameterType.Number, Default = "150" },
        new() { Key = "runNuclei", Label = "Run nuclei on live hosts", Type = ParameterType.Bool, Default = true },
        new() { Key = "nucleiSeverity", Label = "nuclei severities", Type = ParameterType.Text, Default = "medium,high,critical" },
        new() { Key = "screenshots", Label = "Screenshots (gowitness)", Type = ParameterType.Bool, Default = false },
    };

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var domain = (ctx.Target ?? ctx.Get("domain"))?.Trim();
        if (string.IsNullOrWhiteSpace(domain)) { run.Error = "No domain."; return run; }
        var exec = ctx.Executor;
        int maxHosts = ctx.GetInt("maxHosts", 150);

        // ---- 1. subdomains ----
        output.Report("[webrecon] enumerating subdomains…");
        var subs = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { domain };
        var sf = await exec.RunAsync($"command -v subfinder >/dev/null && subfinder -d {domain} -silent 2>/dev/null || echo RF_NO_SUBFINDER", null, null, ct);
        if (sf.StdOut.Contains("RF_NO_SUBFINDER"))
            output.Report("[webrecon] subfinder not installed — using the root domain only.");
        else
            foreach (var l in sf.StdOut.Split('\n')) { var h = l.Trim(); if (h.Length > 0 && !h.Contains(' ')) subs.Add(h); }

        // ---- 2. scope filter ----
        var patterns = (ctx.Get("scopeFilter") ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var hosts = subs.Where(h => InScope(h, patterns, domain)).Take(maxHosts).ToList();
        output.Report($"[webrecon] {hosts.Count} in-scope host(s)");
        run.Findings.Add(new Finding { Title = $"{hosts.Count} in-scope hosts for {domain}", Severity = Severity.Info,
            Category = "Recon", Source = "webrecon", Target = domain, Description = string.Join("\n", hosts.Take(60)) });
        if (hosts.Count == 0) return run;

        // write host list on the box
        await exec.RunAsync($"printf '%s\\n' {string.Join(' ', hosts.Select(Q))} > /tmp/rf_recon_hosts.txt", null, null, ct);

        // ---- 3. httpx probe ----
        output.Report("[webrecon] probing live web hosts…");
        var live = new List<string>();
        var hx = await exec.RunAsync("command -v httpx >/dev/null && httpx -l /tmp/rf_recon_hosts.txt -silent -sc -title -td -nc 2>/dev/null || echo RF_NO_HTTPX", null, output, ct);
        if (hx.StdOut.Contains("RF_NO_HTTPX"))
        {
            output.Report("[webrecon] httpx not installed — falling back to curl liveness.");
            foreach (var h in hosts.Take(40))
            {
                ct.ThrowIfCancellationRequested();
                var c = await exec.RunAsync($"for s in https http; do code=$(curl -s -o /dev/null -w '%{{http_code}}' --max-time 8 $s://{Q(h)}); [ \"$code\" != \"000\" ] && echo \"$s://{h} [$code]\" && break; done", null, null, ct);
                var url = c.StdOut.Trim();
                if (url.Length > 0) { live.Add(url.Split(' ')[0]); AddLive(run, url, domain); }
            }
        }
        else
        {
            foreach (var l in hx.StdOut.Split('\n'))
            {
                var s = StripAnsi(l).Trim();
                if (s.Length == 0 || !s.StartsWith("http")) continue;
                live.Add(s.Split(' ')[0]);
                AddLive(run, s, domain);
            }
        }
        output.Report($"[webrecon] {live.Count} live web host(s)");

        // ---- 4. nuclei ----
        if (ctx.GetBool("runNuclei") && live.Count > 0)
        {
            await exec.RunAsync($"printf '%s\\n' {string.Join(' ', live.Select(Q))} > /tmp/rf_recon_live.txt", null, null, ct);
            var sev = ctx.Get("nucleiSeverity") ?? "medium,high,critical";
            output.Report("[webrecon] nuclei…");
            var nu = await exec.RunAsync($"command -v nuclei >/dev/null && nuclei -l /tmp/rf_recon_live.txt -jsonl -silent -severity {sev} 2>/dev/null || echo RF_NO_NUCLEI", null, output, ct);
            if (nu.StdOut.Contains("RF_NO_NUCLEI")) output.Report("[webrecon] nuclei not installed — skipping.");
            else ParseNuclei(nu.StdOut, domain, run);
        }

        // ---- 5. screenshots ----
        if (ctx.GetBool("screenshots") && live.Count > 0)
        {
            output.Report("[webrecon] gowitness screenshots…");
            var dir = $"~/rangeforge/screens/{domain}";
            var gw = await exec.RunAsync(
                $"command -v gowitness >/dev/null && (mkdir -p {dir}; gowitness scan file -f /tmp/rf_recon_live.txt --screenshot-path {dir} 2>/dev/null || gowitness file -f /tmp/rf_recon_live.txt -P {dir} 2>/dev/null; ls {dir}/*.png 2>/dev/null | wc -l) || echo RF_NO_GOWITNESS", null, output, ct);
            if (gw.StdOut.Contains("RF_NO_GOWITNESS")) output.Report("[webrecon] gowitness not installed — skipping.");
            else
            {
                var n = gw.StdOut.Split('\n').Select(x => x.Trim()).LastOrDefault(x => int.TryParse(x, out _)) ?? "?";
                run.Findings.Add(new Finding { Title = $"{n} screenshots captured", Severity = Severity.Info,
                    Category = "Recon", Source = "gowitness", Target = domain, Description = $"Saved on host at {dir}" });
            }
        }

        output.Report($"[webrecon] done — {run.Findings.Count} findings");
        return run;
    }

    private static void AddLive(ToolRun run, string line, string domain) =>
        run.Findings.Add(new Finding { Title = "Live: " + line.Split(' ')[0], Severity = Severity.Info,
            Category = "Web asset", Source = "httpx", Target = domain, Description = line });

    private static bool InScope(string host, string[] patterns, string root)
    {
        if (patterns.Length == 0) return host.EndsWith("." + root, StringComparison.OrdinalIgnoreCase) || host.Equals(root, StringComparison.OrdinalIgnoreCase);
        foreach (var p in patterns)
        {
            if (host.Equals(p.TrimStart('*', '.'), StringComparison.OrdinalIgnoreCase)) return true;
            // '*' matches any subdomain depth (a.b.example.com is in *.example.com)
            var rx = "^" + Regex.Escape(p).Replace("\\*", "[A-Za-z0-9_.-]+") + "$";
            if (Regex.IsMatch(host, rx, RegexOptions.IgnoreCase)) return true;
        }
        return false;
    }

    private static void ParseNuclei(string stdout, string domain, ToolRun run)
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
                var matched = root.TryGetProperty("matched-at", out var ma) ? ma.GetString() : "";
                run.Findings.Add(new Finding { Title = $"nuclei: {name}",
                    Severity = sev switch { "critical" => Severity.Critical, "high" => Severity.High, "medium" => Severity.Medium, "low" => Severity.Low, _ => Severity.Info },
                    Category = "nuclei", Source = "nuclei", Target = matched ?? domain, Description = $"Matched at {matched}" });
            }
            catch { }
        }
    }

    private static string Q(string s) => "'" + s.Replace("'", "'\\''") + "'";
    private static string StripAnsi(string s) => Regex.Replace(s, @"\x1B\[[0-9;]*m", "");
}
