using System.Net.Http;
using System.Text.Json;
using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// Passive archived-URL harvesting from the Wayback Machine (Internet Archive CDX API) — the
/// local equivalent of waybackurls. Surfaces historical paths, endpoints, and parameters for a
/// domain and its subdomains. Public data, no key. Scope-exempt as passive OSINT.
/// </summary>
public sealed class WaybackTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "wayback-urls",
        Name = "Wayback / Archived URLs (OSINT)",
        Category = ToolCategory.Osint,
        Description = "Harvest archived URLs for a domain (and subdomains) from the Internet Archive.",
        Runner = "builtin",
        DefaultExecutor = ExecutorKind.Local,
        Tags = new[] { "osint", "wayback", "archive", "urls", "waybackurls", "passive" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "target", Label = "Domain", Type = ParameterType.Target, Required = true,
                Help = "e.g. example.com — includes subdomains." },
        new() { Key = "limit", Label = "Max URLs", Type = ParameterType.Text, Default = "500" },
    };

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var domain = (ctx.Get("target") ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        domain = domain.Replace("https://", "").Replace("http://", "");
        var slash = domain.IndexOf('/'); if (slash >= 0) domain = domain[..slash];
        if (domain.Length == 0) { run.Error = "Provide a domain."; return run; }
        var limit = int.TryParse(ctx.Get("limit"), out var l) && l > 0 ? l : 500;

        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(40) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("RangeForge/1.0 (+OSINT)");

        output.Report("[wayback] querying Internet Archive CDX …");
        var url = $"https://web.archive.org/cdx/search/cdx?url={domain}&matchType=domain" +
                  $"&fl=original&collapse=urlkey&output=json&limit={limit}";
        string? json;
        try
        {
            using var resp = await http.GetAsync(url, ct);
            json = resp.IsSuccessStatusCode ? await resp.Content.ReadAsStringAsync(ct) : null;
        }
        catch (Exception ex) { run.Error = "Wayback query failed: " + ex.Message; return run; }

        var urls = ParseWaybackCdx(json);
        if (urls.Count == 0)
        {
            output.Report("[wayback] no archived URLs found.");
            run.Findings.Add(new Finding
            {
                Title = $"Archived URLs: 0 for {domain}",
                Severity = Severity.Info, Category = "OSINT", Source = "wayback", Target = domain,
                Description = "The Internet Archive had no captured URLs for this domain."
            });
            return run;
        }

        run.Findings.Add(new Finding
        {
            Title = $"Archived URLs: {urls.Count} for {domain}",
            Severity = Severity.Info, Category = "OSINT", Source = "wayback", Target = domain,
            Description = string.Join("\n", urls)
        });
        output.Report($"[wayback] {urls.Count} archived URL(s).");
        return run;
    }

    // ---------------- parser (static, testable) ----------------

    /// <summary>CDX JSON is an array of rows; row 0 is the header (["original"]); the rest are [url].</summary>
    public static List<string> ParseWaybackCdx(string? json)
    {
        var set = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(json)) return set;
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Array) return set;
            bool first = true;
            foreach (var row in doc.RootElement.EnumerateArray())
            {
                if (first) { first = false; continue; }   // header row
                if (row.ValueKind != JsonValueKind.Array || row.GetArrayLength() == 0) continue;
                var u = row[0].GetString();
                if (!string.IsNullOrWhiteSpace(u) && seen.Add(u)) set.Add(u);
            }
        }
        catch { /* ignore */ }
        return set;
    }
}
