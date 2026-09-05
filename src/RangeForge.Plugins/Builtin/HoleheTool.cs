using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// Email → account discovery via Holehe (run on Kali): checks 100+ sites for whether an email
/// address has a registered account, using each site's password-reset/registration signals —
/// without notifying the account owner. Ideal for recovering your own forgotten accounts.
/// Passive OSINT; authorized/own-account use.
/// </summary>
public sealed class HoleheTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "holehe",
        Name = "Email → Accounts (Holehe) (OSINT)",
        Category = ToolCategory.Osint,
        Description = "Find which sites an email address is registered on (Holehe, runs on Kali).",
        Runner = "builtin",
        DefaultExecutor = ExecutorKind.Ssh,
        Tags = new[] { "osint", "email", "accounts", "holehe", "social", "passive" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "email", Label = "Email address", Type = ParameterType.Text, Required = true,
                Help = "The email to check for registered accounts (e.g. your own forgotten one)." },
    };

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var email = (ctx.Get("email") ?? "").Trim();
        if (email.Length == 0 || !email.Contains('@')) { run.Error = "Provide a valid email address."; return run; }

        output.Report($"[holehe] checking accounts for {email} …");
        var cmd = $"command -v holehe >/dev/null || {{ echo RF_NO_HOLEHE; exit 0; }}; " +
                  $"holehe {Q(email)} --only-used --no-color 2>&1";
        var r = await ctx.Executor.RunAsync(cmd, null, output, ct);
        run.StdOut = r.StdOut;
        if (r.StdOut.Contains("RF_NO_HOLEHE"))
        {
            run.Error = "holehe not installed on the host. Install with: pipx install holehe  (or pip install holehe).";
            output.Report("[holehe] " + run.Error);
            return run;
        }

        var sites = ParseUsedSites(r.StdOut);
        foreach (var site in sites)
            run.Findings.Add(new Finding
            {
                Title = $"Account found: {site}",
                Severity = Severity.Info, Category = "OSINT-Account", Source = "holehe", Target = email,
                Description = $"{email} has a registered account on {site}."
            });

        if (sites.Count > 0)
            run.Findings.Insert(0, new Finding
            {
                Title = $"{email}: {sites.Count} account(s) found",
                Severity = Severity.Info, Category = "OSINT", Source = "holehe", Target = email,
                Description = "Registered on:\n" + string.Join("\n", sites)
            });
        else
            output.Report("[holehe] no accounts found (or all sites rate-limited — try again later).");

        output.Report($"[holehe] done — {sites.Count} account(s).");
        return run;
    }

    /// <summary>Holehe prints one "[+] domain" line per site the email is registered on.</summary>
    public static List<string> ParseUsedSites(string stdout)
    {
        var list = new List<string>();
        if (string.IsNullOrEmpty(stdout)) return list;
        foreach (var raw in stdout.Replace("\r", "").Split('\n'))
        {
            var line = raw.Trim();
            if (!line.StartsWith("[+]")) continue;
            var rest = line[3..].Trim();
            var site = rest.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(site) && !list.Contains(site)) list.Add(site!);
        }
        return list;
    }

    private static string Q(string s) => "'" + s.Replace("'", "'\\''") + "'";
}
