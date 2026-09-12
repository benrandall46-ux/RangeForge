using System.Text.RegularExpressions;
using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// Username → profiles across hundreds of sites via Maigret (run on Kali). Pairs with the
/// Holehe email lookup (email → username → more profiles). Passive OSINT.
/// </summary>
public sealed class MaigretTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "maigret",
        Name = "Username → Profiles (Maigret) (OSINT)",
        Category = ToolCategory.Osint,
        Description = "Find social/media profiles for a username across many sites (Maigret, runs on Kali).",
        Runner = "builtin",
        DefaultExecutor = ExecutorKind.Ssh,
        Tags = new[] { "osint", "username", "profiles", "maigret", "sherlock", "social", "passive" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "username", Label = "Username", Type = ParameterType.Text, Required = true },
        new() { Key = "timeout", Label = "Per-site timeout (s)", Type = ParameterType.Text, Default = "15" },
    };

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var user = (ctx.Get("username") ?? "").Trim();
        if (user.Length == 0) { run.Error = "Provide a username."; return run; }
        var timeout = int.TryParse(ctx.Get("timeout"), out var t) && t > 0 ? t : 15;

        output.Report($"[maigret] searching profiles for {user} …");
        var cmd = "command -v maigret >/dev/null || { echo RF_NO_MAIGRET; exit 0; }; " +
                  $"maigret {Q(user)} --no-color --timeout {timeout} 2>&1";
        var r = await ctx.Executor.RunAsync(cmd, null, output, ct);
        if (r.StdOut.Contains("RF_NO_MAIGRET"))
        {
            run.Error = "maigret not installed on the host (pipx install maigret).";
            output.Report("[maigret] " + run.Error);
            return run;
        }

        var profiles = ParseProfiles(r.StdOut);
        foreach (var (site, url) in profiles)
            run.Findings.Add(new Finding
            {
                Title = $"Profile: {site}",
                Severity = Severity.Info, Category = "OSINT-Account", Source = "maigret", Target = user,
                Description = $"{user} → {site}", ReproSteps = url
            });

        if (profiles.Count > 0)
            run.Findings.Insert(0, new Finding
            {
                Title = $"{user}: {profiles.Count} profile(s) found",
                Severity = Severity.Info, Category = "OSINT", Source = "maigret", Target = user,
                Description = string.Join("\n", profiles.Select(p => $"{p.Site}: {p.Url}"))
            });
        else output.Report("[maigret] no profiles found.");
        output.Report($"[maigret] done — {profiles.Count} profile(s).");
        return run;
    }

    // Not anchored to line start: maigret interleaves its progress bar on the same line as a result,
    // e.g. "Searching |███ 7/48 [15%] ... [+] GitHub: https://github.com/torvalds".
    private static readonly Regex Found = new(@"\[\+\]\s*([^:\r\n]+?)\s*:\s*(https?://\S+)", RegexOptions.Compiled);

    /// <summary>Maigret prints "[+] Site: https://url" for each found profile (possibly mid-line after a progress bar).</summary>
    public static List<(string Site, string Url)> ParseProfiles(string stdout)
    {
        var list = new List<(string, string)>();
        var seen = new HashSet<string>();
        if (string.IsNullOrEmpty(stdout)) return list;
        foreach (var raw in stdout.Replace("\r", "\n").Split('\n'))
        {
            foreach (Match m in Found.Matches(raw))
            {
                var site = m.Groups[1].Value.Trim();
                var url = m.Groups[2].Value.Trim();
                if (seen.Add(site + "|" + url)) list.Add((site, url));
            }
        }
        return list;
    }

    private static string Q(string s) => "'" + s.Replace("'", "'\\''") + "'";
}
