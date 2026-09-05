using System.Net.Http;
using System.Text;
using System.Text.Json;
using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// Passive domain OSINT: full DNS records (via DNS-over-HTTPS), WHOIS/RDAP registration
/// (registrar, dates, nameservers, status), and certificate-transparency subdomains (crt.sh).
/// All third-party/public data — no key, no scanning. Scope-exempt as passive OSINT.
/// </summary>
public sealed class DomainIntelTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "domain-intel",
        Name = "Domain Intelligence (OSINT)",
        Category = ToolCategory.Osint,
        Description = "DNS records + WHOIS/RDAP registration + cert-transparency subdomains for a domain.",
        Runner = "builtin",
        DefaultExecutor = ExecutorKind.Local,
        Tags = new[] { "osint", "domain", "dns", "whois", "rdap", "subdomains", "crtsh", "passive" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "target", Label = "Domain", Type = ParameterType.Target, Required = true,
                Help = "e.g. example.com (no scheme/path)." },
        new() { Key = "subdomains", Label = "Enumerate subdomains (crt.sh)", Type = ParameterType.Bool, Default = true },
        new() { Key = "whois", Label = "WHOIS / RDAP registration", Type = ParameterType.Bool, Default = true },
    };

    private static readonly string[] RecordTypes = { "A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME" };

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var domain = (ctx.Get("target") ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (domain.Length == 0) { run.Error = "Provide a domain."; return run; }
        // strip scheme/path if the user pasted a URL
        domain = domain.Replace("https://", "").Replace("http://", "");
        var slash = domain.IndexOf('/'); if (slash >= 0) domain = domain[..slash];

        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(25) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("RangeForge/1.0 (+OSINT)");

        // ---- DNS records via DoH (dns.google) ----
        output.Report("[domain-intel] DNS records …");
        var dns = new StringBuilder();
        foreach (var type in RecordTypes)
        {
            var vals = ParseDohAnswers(await GetJson(http, $"https://dns.google/resolve?name={domain}&type={type}", ct), type);
            if (vals.Count > 0) dns.AppendLine($"{type,-6}: {string.Join(type is "TXT" ? "\n        " : ", ", vals)}");
        }
        run.Findings.Add(new Finding
        {
            Title = $"DNS records: {domain}",
            Severity = Severity.Info, Category = "OSINT", Source = "doh", Target = domain,
            Description = dns.Length > 0 ? dns.ToString().TrimEnd() : "No DNS records resolved."
        });

        // ---- WHOIS / RDAP ----
        if (ctx.GetBool("whois"))
        {
            output.Report("[domain-intel] WHOIS / RDAP …");
            var rdap = ParseRdapDomain(await GetJson(http, $"https://rdap.org/domain/{domain}", ct));
            if (rdap is not null)
            {
                var sb = new StringBuilder();
                if (rdap.Registrar is not null) sb.AppendLine($"Registrar: {rdap.Registrar}");
                if (rdap.Created is not null) sb.AppendLine($"Registered: {rdap.Created}");
                if (rdap.Expires is not null) sb.AppendLine($"Expires: {rdap.Expires}");
                if (rdap.Nameservers.Count > 0) sb.AppendLine($"Nameservers: {string.Join(", ", rdap.Nameservers)}");
                if (rdap.Status.Count > 0) sb.AppendLine($"Status: {string.Join(", ", rdap.Status)}");
                run.Findings.Add(new Finding
                {
                    Title = $"Registration: {domain}",
                    Severity = Severity.Info, Category = "OSINT", Source = "rdap", Target = domain,
                    Description = sb.Length > 0 ? sb.ToString().TrimEnd() : "RDAP returned no registration detail."
                });
            }
            else output.Report("[domain-intel] no RDAP registration data (TLD may not support RDAP).");
        }

        // ---- certificate-transparency subdomains (crt.sh) ----
        if (ctx.GetBool("subdomains"))
        {
            output.Report("[domain-intel] subdomains (crt.sh) …");
            var subs = ParseCrtSh(await GetJson(http, $"https://crt.sh/?q=%25.{domain}&output=json", ct), domain);
            if (subs.Count > 0)
                run.Findings.Add(new Finding
                {
                    Title = $"Subdomains: {subs.Count} via crt.sh",
                    Severity = Severity.Info, Category = "OSINT", Source = "crtsh", Target = domain,
                    Description = string.Join("\n", subs)
                });
            else output.Report("[domain-intel] no subdomains from crt.sh (or the service timed out).");
        }

        output.Report($"[domain-intel] done — {run.Findings.Count} finding(s).");
        return run;
    }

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

    public static List<string> ParseDohAnswers(string? json, string type)
    {
        var list = new List<string>();
        if (string.IsNullOrWhiteSpace(json)) return list;
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("Answer", out var ans) || ans.ValueKind != JsonValueKind.Array) return list;
            foreach (var a in ans.EnumerateArray())
            {
                if (!a.TryGetProperty("data", out var d) || d.ValueKind != JsonValueKind.String) continue;
                var val = d.GetString() ?? "";
                if (type == "TXT") val = val.Trim('"');
                if (val.Length > 0 && !list.Contains(val)) list.Add(val);
            }
        }
        catch { /* ignore */ }
        return list;
    }

    public static List<string> ParseCrtSh(string? json, string domain)
    {
        var set = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(json)) return new List<string>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Array) return new List<string>();
            foreach (var e in doc.RootElement.EnumerateArray())
            {
                if (!e.TryGetProperty("name_value", out var nv) || nv.ValueKind != JsonValueKind.String) continue;
                foreach (var raw in (nv.GetString() ?? "").Replace("\r", "").Split('\n'))
                {
                    var name = raw.Trim().TrimStart('*', '.').ToLowerInvariant();
                    if (name.Length == 0) continue;
                    if (name == domain || name.EndsWith("." + domain)) set.Add(name);
                }
            }
        }
        catch { /* ignore */ }
        return set.ToList();
    }

    public sealed record RdapDomain(string? Registrar, string? Created, string? Expires,
                                    List<string> Nameservers, List<string> Status);

    public static RdapDomain? ParseRdapDomain(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var r = doc.RootElement;

            string? created = null, expires = null;
            if (r.TryGetProperty("events", out var events) && events.ValueKind == JsonValueKind.Array)
                foreach (var ev in events.EnumerateArray())
                {
                    var action = ev.TryGetProperty("eventAction", out var ea) ? ea.GetString() : null;
                    var date = ev.TryGetProperty("eventDate", out var ed) ? ed.GetString() : null;
                    if (action == "registration") created = date;
                    else if (action == "expiration") expires = date;
                }

            var status = new List<string>();
            if (r.TryGetProperty("status", out var st) && st.ValueKind == JsonValueKind.Array)
                foreach (var s in st.EnumerateArray()) if (s.GetString() is { Length: > 0 } sv) status.Add(sv);

            var ns = new List<string>();
            if (r.TryGetProperty("nameservers", out var nsArr) && nsArr.ValueKind == JsonValueKind.Array)
                foreach (var n in nsArr.EnumerateArray())
                    if (n.TryGetProperty("ldhName", out var ldh) && ldh.GetString() is { Length: > 0 } nv) ns.Add(nv.ToLowerInvariant());

            string? registrar = null;
            if (r.TryGetProperty("entities", out var ents) && ents.ValueKind == JsonValueKind.Array)
                foreach (var ent in ents.EnumerateArray())
                {
                    var roles = ent.TryGetProperty("roles", out var rl) && rl.ValueKind == JsonValueKind.Array
                        ? rl.EnumerateArray().Select(x => x.GetString()).ToList() : new List<string?>();
                    if (!roles.Contains("registrar")) continue;
                    registrar = VcardFn(ent);
                    break;
                }

            return new RdapDomain(registrar, created, expires, ns, status);
        }
        catch { return null; }
    }

    /// <summary>Pull the formatted-name ("fn") out of an RDAP entity's jCard/vcardArray.</summary>
    private static string? VcardFn(JsonElement entity)
    {
        try
        {
            if (!entity.TryGetProperty("vcardArray", out var vc) || vc.ValueKind != JsonValueKind.Array) return null;
            // vcardArray = ["vcard", [ [name, {}, type, value], ... ]]
            var props = vc[1];
            foreach (var p in props.EnumerateArray())
                if (p.ValueKind == JsonValueKind.Array && p[0].GetString() == "fn")
                    return p[3].GetString();
        }
        catch { /* ignore */ }
        return null;
    }
}
