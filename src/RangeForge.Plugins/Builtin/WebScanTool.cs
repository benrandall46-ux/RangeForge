using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;
using RangeForge.Plugins.Web;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// Built-in web scanner: crawls a target and runs selectable OWASP Top 10 checks
/// (A01 access control, A02 crypto/TLS, A03 XSS+SQLi, A05 misconfig, A06 components,
/// A07 auth, A08 integrity/SRI, A10 SSRF/open-redirect), and can also drive OWASP ZAP
/// as a second engine, merging its alerts. In-process HTTP; authorized targets only.
/// </summary>
public sealed class WebScanTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "webscan",
        Name = "Web Scanner (OWASP)",
        Category = ToolCategory.Web,
        Description = "Crawler + selectable OWASP Top 10 checks, plus optional OWASP ZAP engine.",
        Runner = "builtin",
        DefaultExecutor = ExecutorKind.Local,
        Tags = new[] { "web", "owasp", "xss", "sqli", "ssrf", "crawler", "zap", "dvwa" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "target", Label = "Target URL", Type = ParameterType.Target, Required = true,
                Help = "Base URL, e.g. http://192.168.50.93/dvwa/ . Scope-checked by host." },
        new() { Key = "maxPages", Label = "Max pages to crawl", Type = ParameterType.Number, Default = "25" },
        new() { Key = "cookie", Label = "Session cookie (optional)", Type = ParameterType.Text, Default = "",
                Help = "e.g. PHPSESSID=abc; security=low  — for authenticated DVWA scans." },
        // OWASP toggles
        new() { Key = "chkAccess",   Label = "A01 Broken Access Control (forced browse, methods)", Type = ParameterType.Bool, Default = true },
        new() { Key = "chkCrypto",   Label = "A02 Cryptographic Failures (HTTP, TLS cert)", Type = ParameterType.Bool, Default = true },
        new() { Key = "chkXss",      Label = "A03 Reflected XSS", Type = ParameterType.Bool, Default = true },
        new() { Key = "chkSqli",     Label = "A03 SQL injection (error-based)", Type = ParameterType.Bool, Default = true },
        new() { Key = "chkHeaders",  Label = "A05 Security headers", Type = ParameterType.Bool, Default = true },
        new() { Key = "chkCookies",  Label = "A05 Cookie flags", Type = ParameterType.Bool, Default = true },
        new() { Key = "chkDirList",  Label = "A05 Directory listing", Type = ParameterType.Bool, Default = true },
        new() { Key = "chkBanner",   Label = "A06 Server/version banner", Type = ParameterType.Bool, Default = true },
        new() { Key = "chkAuth",     Label = "A07 Auth (login form / cleartext creds)", Type = ParameterType.Bool, Default = true },
        new() { Key = "chkIntegrity",Label = "A08 Integrity (missing SRI)", Type = ParameterType.Bool, Default = true },
        new() { Key = "chkSsrf",     Label = "A10 SSRF / open redirect", Type = ParameterType.Bool, Default = true },
        // ZAP engine
        new() { Key = "runZap",      Label = "Also run OWASP ZAP", Type = ParameterType.Bool, Default = false },
        new() { Key = "zapUrl",      Label = "ZAP API URL", Type = ParameterType.Text, Default = "",
                Help = "e.g. http://192.168.50.93:8080  (ZAP daemon with API enabled)" },
        new() { Key = "zapKey",      Label = "ZAP API key", Type = ParameterType.Secret },
    };

    private static readonly Regex HrefRx = new(@"href\s*=\s*[""'](?<u>[^""'#\s]+)[""']", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex FormRx = new(@"<form\b(?<attrs>[^>]*)>(?<body>.*?)</form>", RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.Compiled);
    private static readonly Regex ActionRx = new(@"action\s*=\s*[""'](?<a>[^""']*)[""']", RegexOptions.IgnoreCase);
    private static readonly Regex MethodRx = new(@"method\s*=\s*[""'](?<m>[^""']*)[""']", RegexOptions.IgnoreCase);
    private static readonly Regex InputRx = new(@"<(?:input|textarea|select)\b[^>]*\bname\s*=\s*[""'](?<n>[^""']+)[""']", RegexOptions.IgnoreCase);
    private static readonly Regex PwdRx = new(@"<input\b[^>]*type\s*=\s*[""']password[""']", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex ScriptRx = new(@"<script\b(?<attrs>[^>]*\bsrc\s*=\s*[""'](?<u>[^""']+)[""'][^>]*)>", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex SqlErrRx = new(
        @"SQL syntax|mysql_fetch|mysqli?|ORA-\d{5}|Unclosed quotation|ODBC .*Driver|SQLite3::|PostgreSQL.*ERROR|Warning.*\Wpg_|Microsoft OLE DB",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex RedirectParam = new(@"^(url|uri|link|dest|destination|redirect|redirect_uri|next|return|returnurl|return_url|target|continue|go|out|to|u)$", RegexOptions.IgnoreCase);
    private static readonly Regex SsrfParam = new(@"^(url|uri|link|src|dest|domain|host|ip|callback|feed|site|page|path|file|load|open|proxy|fetch|resource|image|img)$", RegexOptions.IgnoreCase);

    private static readonly string[] ForcedPaths =
    {
        ".git/HEAD", ".env", ".htaccess", "web.config", "server-status", "phpinfo.php",
        "wp-config.php.bak", "config.php.bak", "backup.zip", "backup.sql", "admin/", ".DS_Store"
    };

    private sealed record InjPoint(string Method, string Url, Dictionary<string, string> Fields, string TestField);

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var target = ctx.Target ?? ctx.Get("target");
        if (string.IsNullOrWhiteSpace(target)) { run.Error = "No target."; return run; }
        if (!target.StartsWith("http", StringComparison.OrdinalIgnoreCase)) target = "http://" + target;
        if (!Uri.TryCreate(target, UriKind.Absolute, out var baseUri)) { run.Error = "Bad URL."; return run; }

        int maxPages = ctx.GetInt("maxPages", 25);
        var cookie = ctx.Get("cookie");
        var seen = new HashSet<string>();   // finding de-dup keys

        X509Certificate2? serverCert = null;
        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = true, UseCookies = false,
            ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
            { if (cert != null) serverCert = new X509Certificate2(cert.RawData); return true; }
        };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
        http.DefaultRequestHeaders.Add("User-Agent", "RangeForge-WebScan/1.0");
        if (!string.IsNullOrWhiteSpace(cookie)) http.DefaultRequestHeaders.Add("Cookie", cookie);

        run.CommandLine = $"webscan {baseUri} (maxPages={maxPages})";
        output.Report($"[webscan] crawling {baseUri} (max {maxPages} pages)");

        var visited = new HashSet<string>();
        var queue = new Queue<Uri>();
        queue.Enqueue(baseUri);
        var injPoints = new List<InjPoint>();
        bool passiveDone = false, hasPasswordField = false;

        while (queue.Count > 0 && visited.Count < maxPages)
        {
            ct.ThrowIfCancellationRequested();
            var url = queue.Dequeue();
            if (!visited.Add(url.ToString())) continue;

            HttpResponseMessage resp; string body;
            try { resp = await http.GetAsync(url, ct); body = await resp.Content.ReadAsStringAsync(ct); }
            catch (Exception ex) { output.Report($"[webscan] {url} -> {ex.Message}"); continue; }
            output.Report($"[webscan] {(int)resp.StatusCode} {url}");

            if (!passiveDone)
            {
                passiveDone = true;
                if (ctx.GetBool("chkHeaders")) CheckHeaders(resp, url.ToString(), run);
                if (ctx.GetBool("chkBanner")) CheckBanner(resp, url.ToString(), run);
                if (ctx.GetBool("chkCookies")) CheckCookies(resp, url.ToString(), run);
            }
            if (ctx.GetBool("chkDirList") && body.Contains("Index of /", StringComparison.OrdinalIgnoreCase))
                AddUnique(run, seen, new Finding { Title = "Directory listing enabled", Severity = Severity.Medium,
                    Category = "A05:2021 Security Misconfiguration", Source = "custom", Target = url.ToString(),
                    Description = "Server returned an 'Index of /' listing.", ReproSteps = $"GET {url}" });

            if (PwdRx.IsMatch(body)) hasPasswordField = true;
            if (ctx.GetBool("chkAuth") && PwdRx.IsMatch(body))
                AddUnique(run, seen, new Finding { Title = "Login / password form found", Severity = Severity.Info,
                    Category = "A07:2021 Identification & Auth Failures", Source = "custom", Target = url.ToString(),
                    Description = "Password field present — candidate for credential testing via Intruder.",
                    ReproSteps = $"Review the login form at {url}" });
            if (ctx.GetBool("chkIntegrity")) CheckSri(body, baseUri, url.ToString(), run, seen);

            foreach (Match m in HrefRx.Matches(body))
            {
                var abs = MakeAbsolute(url, m.Groups["u"].Value);
                if (abs is null || abs.Host != baseUri.Host) continue;
                if (!visited.Contains(abs.ToString()) && queue.Count + visited.Count < maxPages * 2) queue.Enqueue(abs);
                AddQueryInjPoints(abs, injPoints);
            }
            foreach (Match fm in FormRx.Matches(body)) AddFormInjPoints(url, fm, injPoints);
        }
        output.Report($"[webscan] crawl done: {visited.Count} pages, {injPoints.Count} injection points");

        // ---- A02 crypto / TLS ----
        if (ctx.GetBool("chkCrypto")) CheckCrypto(baseUri, serverCert, hasPasswordField, run);

        // ---- A01 forced browsing + methods ----
        if (ctx.GetBool("chkAccess")) await CheckAccessControl(http, baseUri, run, ct);

        // ---- active per-injection-point ----
        int tested = 0;
        foreach (var ip in injPoints.DistinctBy(p => $"{p.Method}|{p.Url}|{p.TestField}").Take(60))
        {
            ct.ThrowIfCancellationRequested();
            if (ctx.GetBool("chkXss")) await TestXss(http, ip, run, ct);
            if (ctx.GetBool("chkSqli")) await TestSqli(http, ip, run, ct);
            if (ctx.GetBool("chkSsrf")) await TestSsrf(ip, run, seen, ct);
            tested++;
        }
        output.Report($"[webscan] active tests on {tested} points");

        // ---- ZAP engine (optional second engine) ----
        if (ctx.GetBool("runZap"))
        {
            var zapUrl = ctx.Get("zapUrl");
            if (string.IsNullOrWhiteSpace(zapUrl)) output.Report("[zap] enabled but no ZAP API URL set — skipping.");
            else
            {
                try
                {
                    var zap = new ZapClient(zapUrl, ctx.Get("zapKey") ?? "");
                    if (!await zap.IsUpAsync(ct)) output.Report($"[zap] not reachable at {zapUrl} — skipping.");
                    else run.Findings.AddRange(await zap.ScanAsync(baseUri.ToString(), 120, output, ct));
                }
                catch (Exception ex) { output.Report("[zap] error: " + ex.Message); }
            }
        }

        output.Report($"[webscan] {run.Findings.Count} findings total");
        return run;
    }

    // ---------- helpers ----------
    private static void AddUnique(ToolRun run, HashSet<string> seen, Finding f)
    {
        if (seen.Add($"{f.Title}|{f.Target}")) run.Findings.Add(f);
    }

    // ---------- A05 / A06 passive ----------
    private static void CheckHeaders(HttpResponseMessage resp, string url, ToolRun run)
    {
        var present = new HashSet<string>(resp.Headers.Select(h => h.Key)
            .Concat(resp.Content.Headers.Select(h => h.Key)), StringComparer.OrdinalIgnoreCase);
        var wanted = new (string h, string why)[]
        {
            ("Content-Security-Policy", "no CSP — XSS/data-injection mitigations absent"),
            ("X-Frame-Options", "clickjacking protection missing"),
            ("X-Content-Type-Options", "MIME-sniffing not disabled"),
            ("Strict-Transport-Security", "HSTS missing (if HTTPS)"),
            ("Referrer-Policy", "referrer policy not set"),
        };
        foreach (var (h, why) in wanted)
            if (!present.Contains(h))
                run.Findings.Add(new Finding { Title = $"Missing header: {h}", Severity = Severity.Low,
                    Category = "A05:2021 Security Misconfiguration", Source = "custom", Target = url,
                    Description = why, ReproSteps = $"curl -I {url}" });
    }

    private static void CheckBanner(HttpResponseMessage resp, string url, ToolRun run)
    {
        var server = resp.Headers.TryGetValues("Server", out var sv) ? string.Join(",", sv) : null;
        var powered = resp.Headers.TryGetValues("X-Powered-By", out var pv) ? string.Join(",", pv) : null;
        var banner = string.Join(" ", new[] { server, powered }.Where(x => !string.IsNullOrEmpty(x)));
        if (!string.IsNullOrWhiteSpace(banner))
            run.Findings.Add(new Finding { Title = "Server version disclosure", Severity = Severity.Info,
                Category = "A06:2021 Vulnerable & Outdated Components", Source = "custom", Target = url,
                Description = $"Server advertises: {banner}", ReproSteps = $"curl -I {url}" });
    }

    private static void CheckCookies(HttpResponseMessage resp, string url, ToolRun run)
    {
        if (!resp.Headers.TryGetValues("Set-Cookie", out var cookies)) return;
        foreach (var c in cookies)
        {
            var name = c.Split('=')[0];
            var flags = new List<string>();
            if (!c.Contains("HttpOnly", StringComparison.OrdinalIgnoreCase)) flags.Add("HttpOnly");
            if (!c.Contains("Secure", StringComparison.OrdinalIgnoreCase)) flags.Add("Secure");
            if (!c.Contains("SameSite", StringComparison.OrdinalIgnoreCase)) flags.Add("SameSite");
            if (flags.Count > 0)
                run.Findings.Add(new Finding { Title = $"Cookie '{name}' missing {string.Join("/", flags)}",
                    Severity = Severity.Low, Category = "A05:2021 Security Misconfiguration", Source = "custom",
                    Target = url, Description = $"Set-Cookie: {c}", ReproSteps = $"curl -I {url}" });
        }
    }

    // ---------- A02 crypto ----------
    private static void CheckCrypto(Uri baseUri, X509Certificate2? cert, bool hasPassword, ToolRun run)
    {
        if (baseUri.Scheme == "http")
        {
            run.Findings.Add(new Finding
            {
                Title = hasPassword ? "Credentials submitted over cleartext HTTP" : "Site served over cleartext HTTP",
                Severity = hasPassword ? Severity.High : Severity.Medium,
                Category = "A02:2021 Cryptographic Failures", Source = "custom", Target = baseUri.ToString(),
                Description = hasPassword ? "A password field was found on an HTTP page — credentials travel in cleartext."
                                         : "No TLS — traffic is unencrypted.",
                ReproSteps = $"Browse {baseUri} over HTTP and observe no TLS."
            });
            return;
        }
        if (cert is null) return;
        var now = DateTime.UtcNow;
        if (cert.NotAfter.ToUniversalTime() < now)
            run.Findings.Add(new Finding { Title = "TLS certificate expired", Severity = Severity.High,
                Category = "A02:2021 Cryptographic Failures", Source = "custom", Target = baseUri.ToString(),
                Description = $"Certificate expired {cert.NotAfter:yyyy-MM-dd}." });
        else if (cert.NotAfter.ToUniversalTime() < now.AddDays(30))
            run.Findings.Add(new Finding { Title = "TLS certificate expiring soon", Severity = Severity.Low,
                Category = "A02:2021 Cryptographic Failures", Source = "custom", Target = baseUri.ToString(),
                Description = $"Certificate expires {cert.NotAfter:yyyy-MM-dd}." });
        if (cert.Subject == cert.Issuer)
            run.Findings.Add(new Finding { Title = "Self-signed TLS certificate", Severity = Severity.Low,
                Category = "A02:2021 Cryptographic Failures", Source = "custom", Target = baseUri.ToString(),
                Description = $"Issuer equals subject: {cert.Subject}" });
    }

    // ---------- A08 SRI ----------
    private static void CheckSri(string body, Uri baseUri, string pageUrl, ToolRun run, HashSet<string> seen)
    {
        foreach (Match m in ScriptRx.Matches(body))
        {
            var src = m.Groups["u"].Value;
            var abs = MakeAbsolute(baseUri, src);
            if (abs is null || abs.Host == baseUri.Host) continue;          // only external scripts
            if (m.Groups["attrs"].Value.Contains("integrity", StringComparison.OrdinalIgnoreCase)) continue;
            AddUnique(run, seen, new Finding { Title = $"External script without SRI: {abs.Host}", Severity = Severity.Low,
                Category = "A08:2021 Software & Data Integrity Failures", Source = "custom", Target = pageUrl,
                Description = $"<script src=\"{src}\"> has no integrity attribute.",
                ReproSteps = "Add a Subresource Integrity (SRI) hash to third-party scripts." });
        }
    }

    // ---------- A01 access control ----------
    private static async Task CheckAccessControl(HttpClient http, Uri baseUri, ToolRun run, CancellationToken ct)
    {
        var root = new Uri(baseUri.GetLeftPart(UriPartial.Authority) + "/");
        // baseline for a path that should not exist
        int baseStatus = 404; int baseLen = -1;
        try
        {
            var b = await http.GetAsync(new Uri(root, "rf_" + Guid.NewGuid().ToString("N")[..8]), ct);
            baseStatus = (int)b.StatusCode; baseLen = (await b.Content.ReadAsStringAsync(ct)).Length;
        }
        catch { }

        foreach (var p in ForcedPaths)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                var u = new Uri(root, p);
                var r = await http.GetAsync(u, ct);
                if (!r.IsSuccessStatusCode) continue;
                var len = (await r.Content.ReadAsStringAsync(ct)).Length;
                if (baseStatus == 200 && Math.Abs(len - baseLen) <= 32) continue;   // looks like the soft-404 page
                var sev = p.StartsWith(".git") || p.StartsWith(".env") || p.Contains("config") || p.Contains("backup")
                    ? Severity.High : Severity.Medium;
                run.Findings.Add(new Finding { Title = $"Sensitive path accessible: /{p}", Severity = sev,
                    Category = "A01:2021 Broken Access Control", Source = "custom", Target = u.ToString(),
                    Description = $"HTTP {(int)r.StatusCode} for /{p}.", ReproSteps = $"GET {u}" });
            }
            catch { }
        }

        // method tampering
        try
        {
            using var opt = new HttpRequestMessage(HttpMethod.Options, root);
            var r = await http.SendAsync(opt, ct);
            if (r.Headers.TryGetValues("Allow", out var allow))
            {
                var a = string.Join(",", allow);
                if (Regex.IsMatch(a, @"PUT|DELETE|TRACE|PATCH", RegexOptions.IgnoreCase))
                    run.Findings.Add(new Finding { Title = "Risky HTTP methods enabled", Severity = Severity.Low,
                        Category = "A01:2021 Broken Access Control", Source = "custom", Target = root.ToString(),
                        Description = $"Allow: {a}", ReproSteps = $"curl -X OPTIONS {root}" });
            }
        }
        catch { }
    }

    // ---------- A03 active ----------
    private static async Task TestXss(HttpClient http, InjPoint ip, ToolRun run, CancellationToken ct)
    {
        var token = "rf" + Guid.NewGuid().ToString("N")[..6];
        var payload = $"{token}\"><svg/onload=alert(1)>";
        var body = await Send(http, ip, payload, ct);
        if (body is not null && body.Contains(payload, StringComparison.Ordinal))
            run.Findings.Add(new Finding { Title = $"Reflected XSS in '{ip.TestField}'", Severity = Severity.High,
                Category = "A03:2021 Injection", Source = "custom", Target = ip.Url,
                Request = $"{ip.Method} {ip.Url}  {ip.TestField}={payload}",
                Response = "Payload reflected unencoded.", ReproSteps = $"Set {ip.TestField} to: {payload}" });
    }

    private static async Task TestSqli(HttpClient http, InjPoint ip, ToolRun run, CancellationToken ct)
    {
        var body = await Send(http, ip, "'", ct);
        if (body is null) return;
        var m = SqlErrRx.Match(body);
        if (m.Success)
            run.Findings.Add(new Finding { Title = $"SQL injection (error-based) in '{ip.TestField}'",
                Severity = Severity.Critical, Category = "A03:2021 Injection", Source = "custom",
                Target = ip.Url, Request = $"{ip.Method} {ip.Url}  {ip.TestField}='",
                Response = $"SQL error signature: {m.Value}", ReproSteps = $"Set {ip.TestField} to a single quote (')" });
    }

    // ---------- A10 SSRF / open redirect ----------
    private static async Task TestSsrf(InjPoint ip, ToolRun run, HashSet<string> seen, CancellationToken ct)
    {
        if (SsrfParam.IsMatch(ip.TestField))
            AddUnique(run, seen, new Finding { Title = $"Possible SSRF sink: '{ip.TestField}'", Severity = Severity.Info,
                Category = "A10:2021 Server-Side Request Forgery", Source = "custom", Target = ip.Url,
                Description = $"Parameter '{ip.TestField}' takes a URL/host-like value — test for SSRF with an out-of-band listener.",
                ReproSteps = $"Point {ip.TestField} at a collaborator URL and watch for a callback." });

        if (!RedirectParam.IsMatch(ip.TestField)) return;
        const string ext = "https://rf-open-redirect.example";
        try
        {
            using var h = new HttpClientHandler { AllowAutoRedirect = false, ServerCertificateCustomValidationCallback = (_, _, _, _) => true };
            using var c = new HttpClient(h) { Timeout = TimeSpan.FromSeconds(10) };
            var fields = new Dictionary<string, string>(ip.Fields) { [ip.TestField] = ext };
            var qs = string.Join("&", fields.Select(kv => $"{Uri.EscapeDataString(kv.Key)}={Uri.EscapeDataString(kv.Value)}"));
            var sep = ip.Url.Contains('?') ? "&" : "?";
            var r = await c.GetAsync(ip.Url + sep + qs, ct);
            var loc = r.Headers.Location?.ToString() ?? "";
            if ((int)r.StatusCode is >= 300 and < 400 && loc.Contains("rf-open-redirect.example", StringComparison.OrdinalIgnoreCase))
                run.Findings.Add(new Finding { Title = $"Open redirect in '{ip.TestField}'", Severity = Severity.Medium,
                    Category = "A10:2021 Server-Side Request Forgery", Source = "custom", Target = ip.Url,
                    Request = $"{ip.TestField}={ext}", Response = $"Location: {loc}",
                    ReproSteps = $"Set {ip.TestField} to {ext} and follow the redirect." });
        }
        catch { }
    }

    private static async Task<string?> Send(HttpClient http, InjPoint ip, string payload, CancellationToken ct)
    {
        try
        {
            var fields = new Dictionary<string, string>(ip.Fields) { [ip.TestField] = payload };
            if (ip.Method == "POST")
                return await (await http.PostAsync(ip.Url, new FormUrlEncodedContent(fields), ct)).Content.ReadAsStringAsync(ct);
            var qs = string.Join("&", fields.Select(kv => $"{Uri.EscapeDataString(kv.Key)}={Uri.EscapeDataString(kv.Value)}"));
            var sep = ip.Url.Contains('?') ? "&" : "?";
            return await (await http.GetAsync(ip.Url + sep + qs, ct)).Content.ReadAsStringAsync(ct);
        }
        catch { return null; }
    }

    // ---------- parsing ----------
    private static Uri? MakeAbsolute(Uri baseUrl, string href)
        => Uri.TryCreate(baseUrl, WebUtility.HtmlDecode(href), out var u) && (u.Scheme == "http" || u.Scheme == "https") ? u : null;

    private static void AddQueryInjPoints(Uri url, List<InjPoint> pts)
    {
        if (string.IsNullOrEmpty(url.Query)) return;
        var baseUrl = url.GetLeftPart(UriPartial.Path);
        var fields = ParseQuery(url.Query);
        foreach (var k in fields.Keys) pts.Add(new InjPoint("GET", baseUrl, new Dictionary<string, string>(fields), k));
    }

    private static void AddFormInjPoints(Uri pageUrl, Match form, List<InjPoint> pts)
    {
        var method = (MethodRx.Match(form.Groups["attrs"].Value) is { Success: true } mm ? mm.Groups["m"].Value : "GET").ToUpperInvariant();
        if (method != "POST") method = "GET";
        var action = ActionRx.Match(form.Groups["attrs"].Value) is { Success: true } am ? am.Groups["a"].Value : "";
        var actionUri = MakeAbsolute(pageUrl, string.IsNullOrWhiteSpace(action) ? pageUrl.ToString() : action);
        if (actionUri is null) return;
        var fields = new Dictionary<string, string>();
        foreach (Match im in InputRx.Matches(form.Groups["body"].Value)) fields[im.Groups["n"].Value] = "1";
        foreach (var k in fields.Keys.ToList())
            pts.Add(new InjPoint(method, actionUri.GetLeftPart(UriPartial.Path), new Dictionary<string, string>(fields), k));
    }

    private static Dictionary<string, string> ParseQuery(string query)
    {
        var d = new Dictionary<string, string>();
        foreach (var pair in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var kv = pair.Split('=', 2);
            d[Uri.UnescapeDataString(kv[0])] = kv.Length > 1 ? Uri.UnescapeDataString(kv[1]) : "";
        }
        return d;
    }
}
