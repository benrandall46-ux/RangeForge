using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// Passive IP OSINT: geolocation, ISP/org, ASN, reverse DNS, abuse contact, and a free
/// "Shodan-lite" exposure view (open ports / CPEs / known CVEs) — all from third-party data
/// providers (ipwho.is, Shodan InternetDB, RIPEstat, DNS), never by touching the target.
/// No API key required. Legal on any public IP; scope-exempt as passive OSINT.
/// </summary>
public sealed class IpIntelTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "ip-intel",
        Name = "IP Intelligence (OSINT)",
        Category = ToolCategory.Osint,
        Description = "Geolocation, ISP/ASN, reverse DNS, abuse contact + free passive exposure (ports/CVEs) for a public IP.",
        Runner = "builtin",
        DefaultExecutor = ExecutorKind.Local,
        Tags = new[] { "osint", "ip", "geolocation", "asn", "shodan", "passive", "exposure" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "target", Label = "IP or hostname", Type = ParameterType.Target, Required = true,
                Help = "A public IPv4/IPv6 address, or a hostname (resolved to its IP first)." },
        new() { Key = "exposure", Label = "Include passive exposure (Shodan InternetDB)", Type = ParameterType.Bool, Default = true,
                Help = "Open ports, CPEs and known CVEs from Shodan's existing scan data — no scanning is performed." },
    };

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var input = (ctx.Get("target") ?? "").Trim();
        if (input.Length == 0) { run.Error = "Provide an IP or hostname."; return run; }

        // Resolve a hostname to an IP (leave a literal IP as-is).
        string ip = input;
        string? resolvedFrom = null;
        if (!IPAddress.TryParse(input, out _))
        {
            try
            {
                var addrs = await Dns.GetHostAddressesAsync(input, ct);
                var pick = addrs.FirstOrDefault(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                           ?? addrs.FirstOrDefault();
                if (pick is null) { run.Error = $"Could not resolve '{input}'."; return run; }
                ip = pick.ToString();
                resolvedFrom = input;
                output.Report($"[ip-intel] {input} -> {ip}");
            }
            catch (Exception ex) { run.Error = $"DNS resolution failed for '{input}': {ex.Message}"; return run; }
        }

        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("RangeForge/1.0 (+OSINT)");

        // --- geolocation / ISP / ASN (ipwho.is, free, https, no key) ---
        output.Report("[ip-intel] geolocation / ISP …");
        var geo = ParseIpWho(await GetJson(http, $"https://ipwho.is/{ip}", ct));

        // --- reverse DNS (PTR) ---
        string? ptr = null;
        try { ptr = (await Dns.GetHostEntryAsync(ip, ct)).HostName; } catch { /* no PTR */ }

        // --- abuse contact (RIPEstat, free, no key) ---
        var abuse = ParseAbuse(await GetJson(http, $"https://stat.ripe.net/data/abuse-contact-finder/data.json?resource={ip}", ct));

        // --- passive exposure (Shodan InternetDB, free, no key) ---
        ExposureInfo? exposure = null;
        if (ctx.GetBool("exposure"))
        {
            output.Report("[ip-intel] passive exposure (Shodan InternetDB) …");
            exposure = ParseInternetDb(await GetJson(http, $"https://internetdb.shodan.io/{ip}", ct));
        }

        // ---- compose primary profile finding ----
        var sb = new StringBuilder();
        sb.AppendLine($"IP: {ip}" + (resolvedFrom is null ? "" : $"  (resolved from {resolvedFrom})"));
        if (ptr is not null) sb.AppendLine($"Reverse DNS: {ptr}");
        if (geo is not null)
        {
            sb.AppendLine($"Location: {Join(", ", geo.City, geo.Region, geo.Country)}"
                          + (geo.Lat is not null ? $"  ({geo.Lat}, {geo.Lon})" : ""));
            sb.AppendLine($"ISP: {geo.Isp ?? "?"}");
            if (!string.IsNullOrWhiteSpace(geo.Org) && geo.Org != geo.Isp) sb.AppendLine($"Organization: {geo.Org}");
            if (geo.Asn is not null) sb.AppendLine($"ASN: AS{geo.Asn}" + (geo.ConnDomain is not null ? $"  ({geo.ConnDomain})" : ""));
            if (geo.Type is not null) sb.AppendLine($"Type: {geo.Type}");
        }
        else sb.AppendLine("Geolocation: (lookup failed / no data)");
        if (abuse.Count > 0) sb.AppendLine($"Abuse contact: {string.Join(", ", abuse)}");
        if (exposure is not null && exposure.Hostnames.Count > 0) sb.AppendLine($"Hostnames: {string.Join(", ", exposure.Hostnames)}");

        run.Findings.Add(new Finding
        {
            Title = $"IP profile: {ip}" + (geo?.Country is not null ? $" ({geo.Country})" : ""),
            Severity = Severity.Info, Category = "OSINT", Source = "ip-intel", Target = ip,
            Description = sb.ToString().TrimEnd()
        });

        // ---- exposure findings ----
        if (exposure is not null)
        {
            if (exposure.Ports.Count > 0)
                run.Findings.Add(new Finding
                {
                    Title = $"Exposed ports: {string.Join(", ", exposure.Ports)}",
                    Severity = Severity.Low, Category = "OSINT-Exposure", Source = "shodan-internetdb", Target = ip,
                    Description = "Open ports (from Shodan's existing scan data, no scan performed):\n"
                                  + string.Join(", ", exposure.Ports)
                                  + (exposure.Cpes.Count > 0 ? "\n\nDetected software (CPEs):\n" + string.Join("\n", exposure.Cpes) : "")
                                  + (exposure.Tags.Count > 0 ? "\n\nTags: " + string.Join(", ", exposure.Tags) : "")
                });

            foreach (var cve in exposure.Vulns)
                run.Findings.Add(new Finding
                {
                    Title = $"Known exposure: {cve}",
                    Severity = Severity.High, Category = "OSINT-Exposure", Source = "shodan-internetdb", Target = ip,
                    Description = $"{cve} is associated with a service exposed on {ip} per Shodan's dataset. Verify against the actual running version.",
                    ReproSteps = $"https://nvd.nist.gov/vuln/detail/{cve}"
                });

            if (exposure.Ports.Count == 0 && exposure.Vulns.Count == 0)
                output.Report("[ip-intel] no passive exposure data for this IP (not in Shodan's dataset).");
        }

        output.Report($"[ip-intel] done — {run.Findings.Count} finding(s).");
        return run;
    }

    // ---------------- HTTP ----------------

    private static async Task<string?> GetJson(HttpClient http, string url, CancellationToken ct)
    {
        try
        {
            using var resp = await http.GetAsync(url, ct);
            if (!resp.IsSuccessStatusCode) return null;
            return await resp.Content.ReadAsStringAsync(ct);
        }
        catch { return null; }
    }

    // ---------------- parsers (static, testable) ----------------

    public sealed record IpGeo(string? Country, string? Region, string? City, string? Lat, string? Lon,
                               string? Isp, string? Org, long? Asn, string? ConnDomain, string? Type);

    public static IpGeo? ParseIpWho(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var r = doc.RootElement;
            if (r.TryGetProperty("success", out var ok) && ok.ValueKind == JsonValueKind.False) return null;

            string? S(string k) => r.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            string? N(string k) => r.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetRawText() : null;

            long? asn = null; string? isp = null, org = null, domain = null;
            if (r.TryGetProperty("connection", out var c) && c.ValueKind == JsonValueKind.Object)
            {
                if (c.TryGetProperty("asn", out var a) && a.ValueKind == JsonValueKind.Number) asn = a.GetInt64();
                isp = c.TryGetProperty("isp", out var i) && i.ValueKind == JsonValueKind.String ? i.GetString() : null;
                org = c.TryGetProperty("org", out var o) && o.ValueKind == JsonValueKind.String ? o.GetString() : null;
                domain = c.TryGetProperty("domain", out var d) && d.ValueKind == JsonValueKind.String ? d.GetString() : null;
            }
            return new IpGeo(S("country"), S("region"), S("city"), N("latitude"), N("longitude"),
                             isp, org, asn, domain, S("type"));
        }
        catch { return null; }
    }

    public sealed class ExposureInfo
    {
        public List<int> Ports { get; } = new();
        public List<string> Cpes { get; } = new();
        public List<string> Hostnames { get; } = new();
        public List<string> Tags { get; } = new();
        public List<string> Vulns { get; } = new();
    }

    public static ExposureInfo? ParseInternetDb(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var r = doc.RootElement;
            if (r.TryGetProperty("detail", out _) && !r.TryGetProperty("ports", out _)) return new ExposureInfo(); // "no information"
            var e = new ExposureInfo();
            if (r.TryGetProperty("ports", out var ports) && ports.ValueKind == JsonValueKind.Array)
                foreach (var p in ports.EnumerateArray()) if (p.ValueKind == JsonValueKind.Number) e.Ports.Add(p.GetInt32());
            AddStrings(r, "cpes", e.Cpes);
            AddStrings(r, "hostnames", e.Hostnames);
            AddStrings(r, "tags", e.Tags);
            AddStrings(r, "vulns", e.Vulns);
            return e;
        }
        catch { return null; }
    }

    public static List<string> ParseAbuse(string? json)
    {
        var list = new List<string>();
        if (string.IsNullOrWhiteSpace(json)) return list;
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("data", out var data) &&
                data.TryGetProperty("abuse_contacts", out var arr) && arr.ValueKind == JsonValueKind.Array)
                foreach (var a in arr.EnumerateArray())
                    if (a.ValueKind == JsonValueKind.String && a.GetString() is { Length: > 0 } s) list.Add(s);
        }
        catch { /* ignore */ }
        return list;
    }

    private static void AddStrings(JsonElement r, string key, List<string> dest)
    {
        if (r.TryGetProperty(key, out var arr) && arr.ValueKind == JsonValueKind.Array)
            foreach (var x in arr.EnumerateArray())
                if (x.ValueKind == JsonValueKind.String && x.GetString() is { Length: > 0 } s) dest.Add(s);
    }

    private static string Join(string sep, params string?[] parts)
        => string.Join(sep, parts.Where(p => !string.IsNullOrWhiteSpace(p)));
}
