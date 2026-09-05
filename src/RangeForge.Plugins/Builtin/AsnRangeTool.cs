using System.Net;
using System.Text.Json;
using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// ASN → IP-range mapping via RIPEstat (free, no key). Given an ASN (or an IP, whose ASN is
/// resolved first) lists the holder and all announced prefixes. Passive OSINT.
/// </summary>
public sealed class AsnRangeTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "asn-ranges",
        Name = "ASN → IP Ranges (OSINT)",
        Category = ToolCategory.Osint,
        Description = "List the announced IP prefixes and holder for an ASN (or the ASN behind an IP).",
        Runner = "builtin",
        DefaultExecutor = ExecutorKind.Local,
        Tags = new[] { "osint", "asn", "bgp", "prefixes", "iprange", "passive" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "target", Label = "ASN or IP", Type = ParameterType.Target, Required = true,
                Help = "e.g. AS15169, 15169, or 8.8.8.8 (its ASN is resolved first)." },
    };

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var input = (ctx.Get("target") ?? "").Trim();
        if (input.Length == 0) { run.Error = "Provide an ASN or IP."; return run; }

        using var http = OsintHttp.New(25);

        long? asn = null;
        var digits = input.TrimStart('A', 'S', 'a', 's');
        if (long.TryParse(digits, out var a)) asn = a;
        else if (IPAddress.TryParse(input, out _))
        {
            output.Report($"[asn] resolving ASN for {input} …");
            asn = ParseIpAsn(await OsintHttp.GetJson(http, $"https://stat.ripe.net/data/network-info/data.json?resource={input}", ct));
            if (asn is null) { run.Error = $"Could not find an ASN for {input}."; return run; }
            output.Report($"[asn] {input} -> AS{asn}");
        }
        else { run.Error = "Enter an ASN (e.g. 15169) or an IP address."; return run; }

        output.Report($"[asn] AS{asn} holder + prefixes …");
        var holder = ParseHolder(await OsintHttp.GetJson(http, $"https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn}", ct));
        var prefixes = ParsePrefixes(await OsintHttp.GetJson(http, $"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}", ct));

        run.Findings.Add(new Finding
        {
            Title = $"AS{asn}: {holder ?? "(unknown)"}",
            Severity = Severity.Info, Category = "OSINT", Source = "ripestat", Target = $"AS{asn}",
            Description = $"ASN: AS{asn}\nHolder: {holder ?? "?"}\nAnnounced prefixes: {prefixes.Count}"
        });
        if (prefixes.Count > 0)
            run.Findings.Add(new Finding
            {
                Title = $"AS{asn}: {prefixes.Count} IP prefix(es)",
                Severity = Severity.Info, Category = "OSINT-Range", Source = "ripestat", Target = $"AS{asn}",
                Description = string.Join("\n", prefixes)
            });
        output.Report($"[asn] done — {prefixes.Count} prefix(es).");
        return run;
    }

    /// <summary>RIPEstat network-info: data.asns is a list of ASN strings for the IP.</summary>
    public static long? ParseIpAsn(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("data", out var d) &&
                d.TryGetProperty("asns", out var asns) && asns.ValueKind == JsonValueKind.Array)
                foreach (var x in asns.EnumerateArray())
                {
                    var s = x.ValueKind == JsonValueKind.String ? x.GetString() : x.GetRawText();
                    if (long.TryParse(s, out var v)) return v;
                }
        }
        catch { }
        return null;
    }

    /// <summary>RIPEstat as-overview: data.holder, e.g. "GOOGLE - Google LLC, US".</summary>
    public static string? ParseHolder(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("data", out var d) && d.TryGetProperty("holder", out var h) && h.ValueKind == JsonValueKind.String)
                return h.GetString();
        }
        catch { }
        return null;
    }

    /// <summary>RIPEstat announced-prefixes: data.prefixes[].prefix.</summary>
    public static List<string> ParsePrefixes(string? json)
    {
        var list = new List<string>();
        if (string.IsNullOrWhiteSpace(json)) return list;
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("data", out var d) &&
                d.TryGetProperty("prefixes", out var arr) && arr.ValueKind == JsonValueKind.Array)
                foreach (var p in arr.EnumerateArray())
                    if (p.TryGetProperty("prefix", out var pr) && pr.GetString() is { Length: > 0 } s && !list.Contains(s)) list.Add(s);
        }
        catch { }
        return list;
    }
}
