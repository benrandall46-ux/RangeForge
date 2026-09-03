using System.Text.RegularExpressions;
using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// AutoRecon-style enumeration of a single host: nmap service scan, then per-service enum
/// (web: whatweb / dir brute / nikto; SMB: enum4linux / smbclient; FTP anon), consolidated
/// into findings. Runs the underlying tools on the chosen executor (normally Kali).
/// Authorized targets only; scope-checked.
/// </summary>
public sealed class AutoReconTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "autorecon",
        Name = "AutoRecon (enumerate host)",
        Category = ToolCategory.Recon,
        Description = "nmap + per-service enum (web/SMB/FTP) against one host, consolidated.",
        Runner = "builtin",
        DefaultExecutor = ExecutorKind.Ssh,
        Tags = new[] { "recon", "enum", "autorecon", "nmap", "web", "smb", "oscp" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "target", Label = "Target host/IP", Type = ParameterType.Target, Required = true },
        new() { Key = "timing", Label = "Timing (-T)", Type = ParameterType.Choice,
                Options = new[] { "0","1","2","3","4","5" }, Default = "4" },
        new() { Key = "fullPorts", Label = "All ports (-p-)", Type = ParameterType.Bool, Default = false },
        new() { Key = "webDirs", Label = "Web directory brute (gobuster/ffuf)", Type = ParameterType.Bool, Default = true },
        new() { Key = "webWordlist", Label = "Dir wordlist (on host)", Type = ParameterType.Text, Default = "/usr/share/wordlists/dirb/common.txt" },
        new() { Key = "nikto", Label = "Nikto on web ports (slow)", Type = ParameterType.Bool, Default = false },
        new() { Key = "smbEnum", Label = "SMB enum (enum4linux/smbclient)", Type = ParameterType.Bool, Default = true },
    };

    private static readonly Regex PortRx = new(@"^(?<port>\d+)/(?<proto>tcp|udp)\s+open\s+(?<svc>\S+)?\s*(?<ver>.*)$", RegexOptions.Compiled | RegexOptions.Multiline);

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var target = ctx.Target ?? ctx.Get("target");
        if (string.IsNullOrWhiteSpace(target)) { run.Error = "No target."; return run; }
        var t = (ctx.Get("timing") ?? "4")[..1];
        var exec = ctx.Executor;

        // ---- nmap service scan ----
        var nmapCmd = $"nmap -T{t} -sV{(ctx.GetBool("fullPorts") ? " -p-" : "")} {target}";
        output.Report($"[autorecon] {nmapCmd}");
        var nmap = await exec.RunAsync(nmapCmd, null, output, ct);
        var services = new List<(int port, string svc, string ver)>();
        foreach (Match m in PortRx.Matches(nmap.StdOut))
        {
            var port = int.Parse(m.Groups["port"].Value);
            var svc = m.Groups["svc"].Value; var ver = m.Groups["ver"].Value.Trim();
            services.Add((port, svc, ver));
            run.Findings.Add(new Finding { Title = $"Open {port}/tcp {svc}".Trim(), Severity = Severity.Info,
                Category = "Open Port", Source = "nmap", Target = target,
                Description = string.IsNullOrEmpty(ver) ? svc : $"{svc} {ver}" });
        }
        output.Report($"[autorecon] {services.Count} open service(s)");

        // ---- per-service enum ----
        foreach (var (port, svc, _) in services)
        {
            ct.ThrowIfCancellationRequested();
            bool web = svc.Contains("http", StringComparison.OrdinalIgnoreCase) || port is 80 or 443 or 8080 or 8000 or 8443;
            bool smb = svc.Contains("microsoft-ds") || svc.Contains("netbios") || port is 139 or 445;
            bool ftp = svc.Contains("ftp") || port == 21;

            if (web) await EnumWeb(ctx, exec, target, port, svc, run, output, ct);
            else if (smb && ctx.GetBool("smbEnum") && !_smbDone) { await EnumSmb(exec, target, run, output, ct); _smbDone = true; }
            else if (ftp) await EnumFtp(exec, target, run, output, ct);
        }

        output.Report($"[autorecon] done — {run.Findings.Count} findings");
        return run;
    }

    private bool _smbDone;

    private async Task EnumWeb(ToolContext ctx, ICommandExecutor exec, string target, int port, string svc,
        ToolRun run, IProgress<string> output, CancellationToken ct)
    {
        var scheme = (svc.Contains("https", StringComparison.OrdinalIgnoreCase) || port is 443 or 8443) ? "https" : "http";
        var url = $"{scheme}://{target}:{port}";
        output.Report($"[autorecon] web enum {url}");

        var wt = await exec.RunAsync($"whatweb -q --no-errors {url} 2>/dev/null", null, null, ct);
        var line = wt.StdOut.Split('\n').FirstOrDefault(l => l.Trim().Length > 0)?.Trim();
        if (!string.IsNullOrEmpty(line))
            run.Findings.Add(new Finding { Title = $"Web tech ({url})", Severity = Severity.Info, Category = "Web",
                Source = "whatweb", Target = target, Description = line });

        if (ctx.GetBool("webDirs"))
        {
            var wl = ctx.Get("webWordlist") ?? "/usr/share/wordlists/dirb/common.txt";
            var cmd = $"gobuster dir -u {url} -w {wl} -q -t 30 --no-error 2>/dev/null || ffuf -u {url}/FUZZ -w {wl} -mc 200,204,301,302,307,403 -s 2>/dev/null";
            var gb = await exec.RunAsync(cmd, null, output, ct);
            foreach (var l in gb.StdOut.Split('\n'))
            {
                var s = l.Trim();
                if (s.Length == 0) continue;
                // gobuster: "/admin (Status: 301)"  |  ffuf -s: "admin"
                var path = s.StartsWith('/') ? s.Split(' ')[0] : "/" + s.Split(' ')[0];
                run.Findings.Add(new Finding { Title = $"Path {path} ({url})", Severity = Severity.Low, Category = "Web content",
                    Source = "gobuster", Target = target, Description = s, ReproSteps = $"curl {url}{path}" });
            }
        }

        if (ctx.GetBool("nikto"))
        {
            output.Report($"[autorecon] nikto {url} (slow)");
            var nk = await exec.RunAsync($"nikto -host {url} -maxtime 180 2>/dev/null", null, output, ct);
            foreach (var l in nk.StdOut.Split('\n'))
                if (l.TrimStart().StartsWith("+ ") && !l.Contains("Target") && !l.Contains("Start Time"))
                    run.Findings.Add(new Finding { Title = "Nikto: " + Trunc(l.Trim().TrimStart('+', ' '), 80),
                        Severity = Severity.Low, Category = "Web", Source = "nikto", Target = target, Description = l.Trim() });
        }
    }

    private static async Task EnumSmb(ICommandExecutor exec, string target, ToolRun run, IProgress<string> output, CancellationToken ct)
    {
        output.Report($"[autorecon] smb enum {target}");
        var sc = await exec.RunAsync($"smbclient -L //{target}/ -N 2>/dev/null", null, null, ct);
        foreach (Match m in Regex.Matches(sc.StdOut, @"^\s*(?<name>\S+)\s+(?:Disk|IPC|Printer)", RegexOptions.Multiline))
            run.Findings.Add(new Finding { Title = $"SMB share: {m.Groups["name"].Value}", Severity = Severity.Low,
                Category = "SMB", Source = "smbclient", Target = target, ReproSteps = $"smbclient //{target}/{m.Groups["name"].Value} -N" });

        var e4 = await exec.RunAsync($"enum4linux -a {target} 2>/dev/null | grep -E 'user:|Domain Name|OS=' | head -20", null, output, ct);
        if (!string.IsNullOrWhiteSpace(e4.StdOut))
            run.Findings.Add(new Finding { Title = "enum4linux summary", Severity = Severity.Info, Category = "SMB",
                Source = "enum4linux", Target = target, Description = Trunc(e4.StdOut.Trim(), 1500) });
    }

    private static async Task EnumFtp(ICommandExecutor exec, string target, ToolRun run, IProgress<string> output, CancellationToken ct)
    {
        output.Report($"[autorecon] ftp anon check {target}");
        var r = await exec.RunAsync($"curl -s --max-time 10 ftp://{target}/ --user anonymous:anonymous 2>/dev/null && echo RF_ANON_OK", null, null, ct);
        if (r.StdOut.Contains("RF_ANON_OK"))
            run.Findings.Add(new Finding { Title = "FTP anonymous login allowed", Severity = Severity.Medium,
                Category = "FTP", Source = "autorecon", Target = target,
                Description = Trunc(r.StdOut.Replace("RF_ANON_OK", "").Trim(), 500),
                ReproSteps = $"ftp {target}  (user: anonymous)" });
    }

    private static string Trunc(string s, int n) => s.Length > n ? s[..n] + "…" : s;
}
