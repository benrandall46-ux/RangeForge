using System.Text.Json;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Web;

/// <summary>
/// Minimal client for the OWASP ZAP REST API (the second web-scan engine). Talks to a
/// running ZAP daemon: spiders the target, runs an active scan, and pulls alerts,
/// mapping them into RangeForge findings so custom + ZAP results share one report.
/// </summary>
public sealed class ZapClient
{
    private readonly string _base;
    private readonly string _key;
    private readonly HttpClient _http;

    public ZapClient(string baseUrl, string apiKey)
    {
        _base = baseUrl.TrimEnd('/');
        _key = apiKey ?? "";
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
    }

    public async Task<bool> IsUpAsync(CancellationToken ct = default)
    {
        try { await GetJsonAsync("/JSON/core/view/version/", ct); return true; }
        catch { return false; }
    }

    public async Task<List<Finding>> ScanAsync(string url, int maxWaitSeconds,
        IProgress<string> output, CancellationToken ct)
    {
        var q = $"apikey={Uri.EscapeDataString(_key)}&url={Uri.EscapeDataString(url)}";

        // ---- spider ----
        output.Report("[zap] spidering…");
        var spiderId = (await GetJsonAsync($"/JSON/spider/action/scan/?{q}", ct))
            .RootElement.GetProperty("scan").GetString();
        await PollAsync("/JSON/spider/view/status/", "scanId", spiderId, maxWaitSeconds / 2, "spider", output, ct);

        // ---- active scan ----
        output.Report("[zap] active scan…");
        var ascanId = (await GetJsonAsync($"/JSON/ascan/action/scan/?{q}&recurse=true", ct))
            .RootElement.GetProperty("scan").GetString();
        await PollAsync("/JSON/ascan/view/status/", "scanId", ascanId, maxWaitSeconds, "ascan", output, ct);

        // ---- alerts ----
        var alerts = await GetJsonAsync($"/JSON/core/view/alerts/?baseurl={Uri.EscapeDataString(url)}", ct);
        var findings = new List<Finding>();
        if (alerts.RootElement.TryGetProperty("alerts", out var arr))
            foreach (var a in arr.EnumerateArray())
                findings.Add(MapAlert(a));
        output.Report($"[zap] {findings.Count} alerts");
        return findings;
    }

    private async Task PollAsync(string path, string idParam, string? id, int maxSeconds,
        string label, IProgress<string> output, CancellationToken ct)
    {
        if (id is null) return;
        var deadline = DateTime.UtcNow.AddSeconds(maxSeconds);
        while (DateTime.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            var doc = await GetJsonAsync($"{path}?{idParam}={id}", ct);
            var status = doc.RootElement.GetProperty("status").GetString();
            if (status == "100") return;
            output.Report($"[zap] {label} {status}%");
            await Task.Delay(2000, ct);
        }
        output.Report($"[zap] {label} timed out — using partial results");
    }

    private static Finding MapAlert(JsonElement a)
    {
        string S(string k) => a.TryGetProperty(k, out var v) ? v.GetString() ?? "" : "";
        var risk = S("risk");
        var sev = risk switch
        {
            "High" => Severity.High, "Medium" => Severity.Medium,
            "Low" => Severity.Low, _ => Severity.Info
        };
        var cwe = S("cweid");
        return new Finding
        {
            Title = S("alert") is { Length: > 0 } n ? n : S("name"),
            Severity = sev,
            Category = string.IsNullOrEmpty(cwe) ? "ZAP" : $"CWE-{cwe}",
            Source = "zap",
            Target = S("url"),
            Request = string.IsNullOrEmpty(S("param")) ? null : $"param: {S("param")}",
            Response = string.IsNullOrEmpty(S("evidence")) ? null : $"evidence: {S("evidence")}",
            Description = S("description"),
            ReproSteps = S("solution")
        };
    }

    private async Task<JsonDocument> GetJsonAsync(string path, CancellationToken ct)
    {
        var resp = await _http.GetAsync(_base + path, ct);
        resp.EnsureSuccessStatusCode();
        return JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
    }
}
