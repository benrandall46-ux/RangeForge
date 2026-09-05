using System.Text.Json;
using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// Free email breach check via XposedOrNot (no API key). Reports which known data breaches an
/// email appears in. Use on your own addresses; passive OSINT.
/// </summary>
public sealed class BreachCheckTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "breach-check",
        Name = "Email Breach Check (OSINT)",
        Category = ToolCategory.Osint,
        Description = "Check which known data breaches an email appears in (XposedOrNot, free/no key).",
        Runner = "builtin",
        DefaultExecutor = ExecutorKind.Local,
        Tags = new[] { "osint", "email", "breach", "leak", "passive" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "email", Label = "Email address", Type = ParameterType.Text, Required = true },
    };

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var email = (ctx.Get("email") ?? "").Trim();
        if (email.Length == 0 || !email.Contains('@')) { run.Error = "Provide a valid email."; return run; }

        output.Report($"[breach] checking {email} …");
        using var http = OsintHttp.New();
        var breaches = ParseBreaches(await OsintHttp.GetJson(http, $"https://api.xposedornot.com/v1/check-email/{Uri.EscapeDataString(email)}", ct));

        if (breaches.Count == 0)
        {
            output.Report("[breach] no breaches found (or address not in the dataset).");
            run.Findings.Add(new Finding
            {
                Title = $"No breaches: {email}", Severity = Severity.Info, Category = "OSINT",
                Source = "xposedornot", Target = email, Description = "No known breaches for this address."
            });
            return run;
        }

        run.Findings.Add(new Finding
        {
            Title = $"{email}: {breaches.Count} breach(es)",
            Severity = Severity.Medium, Category = "OSINT-Breach", Source = "xposedornot", Target = email,
            Description = "Appears in:\n" + string.Join("\n", breaches)
        });
        output.Report($"[breach] {breaches.Count} breach(es).");
        return run;
    }

    /// <summary>XposedOrNot returns {"breaches":[["Adobe","LinkedIn",...]]} or {"Error":"Not found"}.</summary>
    public static List<string> ParseBreaches(string? json)
    {
        var list = new List<string>();
        if (string.IsNullOrWhiteSpace(json)) return list;
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("breaches", out var b) || b.ValueKind != JsonValueKind.Array) return list;
            foreach (var inner in b.EnumerateArray())
            {
                if (inner.ValueKind == JsonValueKind.Array)
                    foreach (var s in inner.EnumerateArray())
                        if (s.ValueKind == JsonValueKind.String && s.GetString() is { Length: > 0 } v && !list.Contains(v)) list.Add(v);
                else if (inner.ValueKind == JsonValueKind.String && inner.GetString() is { Length: > 0 } v2 && !list.Contains(v2))
                    list.Add(v2);
            }
        }
        catch { /* ignore */ }
        return list;
    }
}
