using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using System.Xml.Linq;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Web;

/// <summary>
/// In-app client for OpenVAS / Greenbone (GVM) over GMP (Greenbone Management Protocol) —
/// XML over TLS, default port 9390. Keeps RangeForge self-contained (no gvm-cli needed):
/// authenticate, create target + task, run the scan, poll, and pull results as findings.
/// Requires a running GVM instance with the remote GMP TLS listener enabled.
/// </summary>
public sealed class GmpClient : IDisposable
{
    // GVM community defaults
    public const string FullAndFastConfig = "daba56c8-73ec-11df-a475-002264764cea";
    public const string OpenVasScanner = "08b69003-5fc2-4037-a479-93b440211c73";

    private TcpClient? _tcp;
    private SslStream? _ssl;

    public async Task ConnectAsync(string host, int port, CancellationToken ct)
    {
        _tcp = new TcpClient();
        await _tcp.ConnectAsync(host, port, ct);
        _ssl = new SslStream(_tcp.GetStream(), false, (_, _, _, _) => true);
        await _ssl.AuthenticateAsClientAsync(host);
    }

    public async Task<bool> AuthenticateAsync(string user, string pass, CancellationToken ct)
    {
        var doc = await SendAsync(
            $"<authenticate><credentials><username>{Esc(user)}</username><password>{Esc(pass)}</password></credentials></authenticate>", ct);
        return doc.Root?.Attribute("status")?.Value == "200";
    }

    /// <summary>Full scan: create target + task, start, poll to completion, return findings.</summary>
    public async Task<List<Finding>> ScanAsync(string target, string configId, string scannerId,
        int maxWaitSeconds, IProgress<string> output, CancellationToken ct)
    {
        var stamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");
        var tgt = await SendAsync($"<create_target><name>rf_{stamp}</name><hosts>{Esc(target)}</hosts></create_target>", ct);
        var targetId = tgt.Root?.Attribute("id")?.Value ?? throw new InvalidOperationException("GVM: create_target failed (" + (tgt.Root?.Attribute("status_text")?.Value ?? "?") + ")");

        var tsk = await SendAsync(
            $"<create_task><name>rf_{stamp}</name><config id=\"{configId}\"/><target id=\"{targetId}\"/><scanner id=\"{scannerId}\"/></create_task>", ct);
        var taskId = tsk.Root?.Attribute("id")?.Value ?? throw new InvalidOperationException("GVM: create_task failed (" + (tsk.Root?.Attribute("status_text")?.Value ?? "?") + ")");

        var start = await SendAsync($"<start_task task_id=\"{taskId}\"/>", ct);
        var reportId = start.Descendants("report_id").FirstOrDefault()?.Value;
        output.Report($"[gvm] scan started (task {taskId})");

        var deadline = DateTime.UtcNow.AddSeconds(maxWaitSeconds);
        while (DateTime.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            await Task.Delay(5000, ct);
            var t = await SendAsync($"<get_tasks task_id=\"{taskId}\"/>", ct);
            var status = t.Descendants("status").FirstOrDefault()?.Value ?? "";
            var progress = t.Descendants("progress").FirstOrDefault()?.Value ?? "";
            output.Report($"[gvm] {status} {progress}%");
            if (status is "Done" or "Stopped") break;
        }

        if (reportId is null) return new();
        var rep = await SendAsync($"<get_reports report_id=\"{reportId}\" details=\"1\"/>", ct);
        return MapFindings(rep, target);
    }

    private static List<Finding> MapFindings(XDocument rep, string target)
    {
        var findings = new List<Finding>();
        foreach (var r in rep.Descendants("result"))
        {
            var name = r.Element("name")?.Value ?? "GVM result";
            var threat = r.Element("threat")?.Value ?? "Log";
            var host = r.Element("host")?.Value ?? target;
            var port = r.Element("port")?.Value ?? "";
            var sevStr = r.Element("severity")?.Value ?? "";
            double.TryParse(sevStr, out var cvss);
            var desc = r.Element("description")?.Value ?? "";
            var nvt = r.Element("nvt");
            var oid = nvt?.Attribute("oid")?.Value ?? "";

            if (threat.Equals("Log", StringComparison.OrdinalIgnoreCase) && cvss <= 0) continue;

            findings.Add(new Finding
            {
                Title = name,
                Severity = threat.ToLowerInvariant() switch
                {
                    "high" => cvss >= 9 ? Severity.Critical : Severity.High,
                    "medium" => Severity.Medium,
                    "low" => Severity.Low,
                    _ => Severity.Info
                },
                Category = "GVM/OpenVAS",
                Source = "openvas",
                Target = $"{host}{(string.IsNullOrEmpty(port) ? "" : ":" + port)}",
                Cvss = cvss > 0 ? cvss : null,
                Description = desc.Length > 4000 ? desc[..4000] : desc,
                ReproSteps = string.IsNullOrEmpty(oid) ? null : $"OpenVAS NVT OID {oid}"
            });
        }
        return findings;
    }

    private async Task<XDocument> SendAsync(string xml, CancellationToken ct)
    {
        if (_ssl is null) throw new InvalidOperationException("Not connected.");
        await _ssl.WriteAsync(Encoding.UTF8.GetBytes(xml), ct);
        await _ssl.FlushAsync(ct);

        var sb = new StringBuilder();
        var buf = new byte[16384];
        while (true)
        {
            int n = await _ssl.ReadAsync(buf, ct);
            if (n == 0) break;
            sb.Append(Encoding.UTF8.GetString(buf, 0, n));
            try { return XDocument.Parse(sb.ToString()); }   // complete once it parses
            catch { /* response still arriving */ }
        }
        return XDocument.Parse(sb.ToString());
    }

    private static string Esc(string s) => System.Security.SecurityElement.Escape(s) ?? s;

    public void Dispose() { try { _ssl?.Dispose(); _tcp?.Dispose(); } catch { } }
}
