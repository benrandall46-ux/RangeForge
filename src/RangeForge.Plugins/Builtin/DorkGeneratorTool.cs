using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// Generates ready-to-run Google dork queries for a target domain, grouped by intent
/// (files, index listings, logins, configs/secrets, subdomains, error leaks, third-party
/// mentions). Produces clickable search URLs — no requests are sent. Scope-exempt OSINT.
/// </summary>
public sealed class DorkGeneratorTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "dork-generator",
        Name = "Google Dork Generator (OSINT)",
        Category = ToolCategory.Osint,
        Description = "Build categorized Google dork search URLs for a domain (files, logins, configs, leaks…).",
        Runner = "builtin",
        DefaultExecutor = ExecutorKind.Local,
        Tags = new[] { "osint", "dork", "google", "recon", "passive" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "target", Label = "Domain", Type = ParameterType.Target, Required = true,
                Help = "e.g. example.com" },
        new() { Key = "engine", Label = "Search engine", Type = ParameterType.Choice,
                Options = new[] { "Google", "Bing", "DuckDuckGo" }, Default = "Google" },
    };

    public Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var d = (ctx.Get("target") ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        d = d.Replace("https://", "").Replace("http://", "");
        var slash = d.IndexOf('/'); if (slash >= 0) d = d[..slash];
        if (d.Length == 0) { run.Error = "Provide a domain."; return Task.FromResult(run); }
        var engine = ctx.Get("engine") ?? "Google";

        foreach (var (category, dorks) in BuildDorks(d))
        {
            var lines = dorks.Select(dk => $"{dk}\n    {SearchUrl(engine, dk)}");
            run.Findings.Add(new Finding
            {
                Title = $"Dorks — {category}",
                Severity = Severity.Info, Category = "OSINT-Dork", Source = "dork-generator", Target = d,
                Description = string.Join("\n\n", lines)
            });
        }
        output.Report($"[dork] generated {run.Findings.Count} dork categor(ies) for {d}.");
        return Task.FromResult(run);
    }

    public static string SearchUrl(string engine, string query)
    {
        var q = Uri.EscapeDataString(query);
        return engine switch
        {
            "Bing" => $"https://www.bing.com/search?q={q}",
            "DuckDuckGo" => $"https://duckduckgo.com/?q={q}",
            _ => $"https://www.google.com/search?q={q}",
        };
    }

    // ---------------- dork catalog (static, testable) ----------------

    public static List<(string Category, List<string> Dorks)> BuildDorks(string d) => new()
    {
        ("Files & documents", new()
        {
            $"site:{d} filetype:pdf", $"site:{d} filetype:xlsx OR filetype:xls",
            $"site:{d} filetype:docx OR filetype:doc", $"site:{d} filetype:csv",
            $"site:{d} filetype:txt", $"site:{d} filetype:xml OR filetype:json",
        }),
        ("Directory / index listings", new()
        {
            $"site:{d} intitle:\"index of\"", $"site:{d} intitle:\"index of\" \"parent directory\"",
            $"site:{d} intitle:\"index of\" (backup OR bak OR old OR sql)",
        }),
        ("Login & admin panels", new()
        {
            $"site:{d} inurl:login", $"site:{d} inurl:admin", $"site:{d} intitle:login OR intitle:signin",
            $"site:{d} inurl:phpmyadmin OR inurl:wp-login",
        }),
        ("Config / secrets exposure", new()
        {
            $"site:{d} ext:env OR ext:cfg OR ext:conf OR ext:ini", $"site:{d} ext:sql OR ext:db OR ext:bak",
            $"site:{d} ext:log", $"site:{d} inurl:config OR inurl:.git",
        }),
        ("Subdomains & non-www", new()
        {
            $"site:*.{d} -www", $"site:{d} -inurl:www",
        }),
        ("Error messages / info leaks", new()
        {
            $"site:{d} \"sql syntax near\" OR \"syntax error has occurred\"", $"site:{d} \"Warning: mysql_\"",
            $"site:{d} intext:\"password\" filetype:txt OR filetype:log",
        }),
        ("Third-party mentions", new()
        {
            $"site:pastebin.com {d}", $"site:github.com {d}", $"site:gitlab.com {d}",
            $"site:trello.com {d}", $"site:s3.amazonaws.com {d}", $"site:linkedin.com/company {d}",
        }),
    };
}
