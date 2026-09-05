using System.Net;
using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// Batch geolocation: geolocates a list of IPs/hosts (ipwho.is, free/no key), producing one
/// finding per host with country/city, ISP/org and ASN. Feeds the GeoIP map view. Passive OSINT.
/// </summary>
public sealed class GeoIpBatchTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "geoip-batch",
        Name = "GeoIP Batch (OSINT)",
        Category = ToolCategory.Osint,
        Description = "Geolocate many IPs/hosts at once (country/city, ISP, ASN) — no key.",
        Runner = "builtin",
        DefaultExecutor = ExecutorKind.Local,
        Tags = new[] { "osint", "geoip", "geolocation", "ip", "batch", "passive" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "targets", Label = "IPs / hosts (one per line)", Type = ParameterType.Multiline, Required = true },
    };

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var items = (ctx.Get("targets") ?? "").Replace("\r", "")
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct().ToList();
        if (items.Count == 0) { run.Error = "Provide at least one IP or host."; return run; }

        using var http = OsintHttp.New();
        int ok = 0;
        foreach (var item in items)
        {
            ct.ThrowIfCancellationRequested();
            string ip = item;
            if (!IPAddress.TryParse(item, out _))
            {
                try
                {
                    var addrs = await Dns.GetHostAddressesAsync(item, ct);
                    var pick = addrs.FirstOrDefault(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) ?? addrs.FirstOrDefault();
                    if (pick is null) { output.Report($"[geoip] {item}: unresolved"); continue; }
                    ip = pick.ToString();
                }
                catch { output.Report($"[geoip] {item}: DNS failed"); continue; }
            }

            output.Report($"[geoip] {item} ({ip}) …");
            var geo = IpIntelTool.ParseIpWho(await OsintHttp.GetJson(http, $"https://ipwho.is/{ip}", ct));
            if (geo is null) { output.Report($"[geoip] {ip}: no geo data"); continue; }

            var loc = string.Join(", ", new[] { geo.City, geo.Region, geo.Country }.Where(s => !string.IsNullOrWhiteSpace(s)));
            run.Findings.Add(new Finding
            {
                Title = $"{item} → {loc}",
                Severity = Severity.Info, Category = "OSINT-Geo", Source = "ipwho", Target = ip,
                Description = $"Host: {item}\nIP: {ip}\nLocation: {loc}" +
                              (geo.Lat is not null ? $"  ({geo.Lat}, {geo.Lon})" : "") +
                              $"\nISP: {geo.Isp ?? "?"}" + (geo.Asn is not null ? $"\nASN: AS{geo.Asn}" : "")
            });
            ok++;
        }

        output.Report($"[geoip] done — {ok}/{items.Count} located.");
        if (ok == 0) run.Error = "No hosts could be geolocated.";
        return run;
    }
}
