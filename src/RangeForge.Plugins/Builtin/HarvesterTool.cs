using System.Text.Json;
using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// Email + host harvesting for a domain via theHarvester (run on Kali), using free/no-key
/// sources (crt.sh, DuckDuckGo, Bing, OTX, HackerTarget, RapidDNS…). Passive OSINT.
/// </summary>
public sealed class HarvesterTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "theharvester",
        Name = "Email / Host Harvest (theHarvester) (OSINT)",
        Category = ToolCategory.Osint,
        Description = "Harvest emails and hosts for a domain from free OSINT sources (theHarvester, runs on Kali).",
        Runner = "builtin",
        DefaultExecutor = ExecutorKind.Ssh,
        Tags = new[] { "osint", "email", "harvest", "theharvester", "subdomains", "passive" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "target", Label = "Domain", Type = ParameterType.Target, Required = true },
        new() { Key = "sources", Label = "Sources (-b)", Type = ParameterType.Text,
                Default = "crtsh,duckduckgo,bing,hackertarget,otx,rapiddns,anubis,certspotter,urlscan",
                Help = "Comma-separated free theHarvester sources (no API key)." },
    };

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var domain = (ctx.Get("target") ?? "").Trim();
        if (domain.Length == 0) { run.Error = "Provide a domain."; return run; }
        var sources = string.IsNullOrWhiteSpace(ctx.Get("sources")) ? "crtsh,duckduckgo,bing" : ctx.Get("sources")!;

        output.Report($"[theHarvester] {domain} via {sources} …");
        var cmd = "command -v theHarvester >/dev/null || { echo RF_NO_THEHARVESTER; exit 0; }; " +
                  "rm -f /tmp/rf_th.json; " +
                  $"theHarvester -d {Q(domain)} -b {Q(sources)} -f /tmp/rf_th >/dev/null 2>&1; " +
                  "echo '=== JSON ==='; cat /tmp/rf_th.json 2>/dev/null";
        var r = await ctx.Executor.RunAsync(cmd, null, output, ct);
        if (r.StdOut.Contains("RF_NO_THEHARVESTER"))
        {
            run.Error = "theHarvester not installed on the host (Kali: sudo apt install theharvester).";
            output.Report("[theHarvester] " + run.Error);
            return run;
        }

        var idx = r.StdOut.IndexOf("=== JSON ===", StringComparison.Ordinal);
        var json = idx >= 0 ? r.StdOut[(idx + 12)..].Trim() : "";
        var (emails, hosts) = ParseHarvest(json);

        if (emails.Count > 0)
        {
            run.Findings.Add(new Finding
            {
                Title = $"Emails: {emails.Count} for {domain}",
                Severity = Severity.Info, Category = "OSINT", Source = "theharvester", Target = domain,
                Description = string.Join("\n", emails)
            });
            foreach (var e in emails)
                run.Findings.Add(new Finding
                {
                    Title = $"Email: {e}", Severity = Severity.Info, Category = "OSINT-Email",
                    Source = "theharvester", Target = domain, Description = e
                });
        }
        if (hosts.Count > 0)
            run.Findings.Add(new Finding
            {
                Title = $"Hosts: {hosts.Count} for {domain}",
                Severity = Severity.Info, Category = "OSINT", Source = "theharvester", Target = domain,
                Description = string.Join("\n", hosts)
            });

        if (emails.Count == 0 && hosts.Count == 0)
            output.Report("[theHarvester] no emails/hosts found with these sources.");
        output.Report($"[theHarvester] done — {emails.Count} email(s), {hosts.Count} host(s).");
        return run;
    }

    public static (List<string> Emails, List<string> Hosts) ParseHarvest(string? json)
    {
        var emails = new List<string>(); var hosts = new List<string>();
        if (string.IsNullOrWhiteSpace(json)) return (emails, hosts);
        try
        {
            using var doc = JsonDocument.Parse(json);
            var r = doc.RootElement;
            void Pull(string key, List<string> dest)
            {
                if (r.TryGetProperty(key, out var arr) && arr.ValueKind == JsonValueKind.Array)
                    foreach (var x in arr.EnumerateArray())
                        if (x.ValueKind == JsonValueKind.String && x.GetString() is { Length: > 0 } s && !dest.Contains(s)) dest.Add(s);
            }
            Pull("emails", emails);
            Pull("hosts", hosts);
        }
        catch { /* ignore */ }
        return (emails, hosts);
    }

    private static string Q(string s) => "'" + s.Replace("'", "'\\''") + "'";
}
