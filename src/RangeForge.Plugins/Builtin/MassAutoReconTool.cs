using System.Text.RegularExpressions;
using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// Runs AutoRecon across a whole CIDR/range: nmap -sn discovery to find live hosts, then the
/// full per-host AutoRecon enumeration on each. Findings are consolidated (and roll up to the
/// matching target workspaces). Runs on Kali. Authorized ranges only; scope-checked on the CIDR.
/// </summary>
public sealed class MassAutoReconTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "massrecon",
        Name = "AutoRecon (range)",
        Category = ToolCategory.Recon,
        Description = "Discover a CIDR, then run AutoRecon per live host.",
        Runner = "builtin",
        DefaultExecutor = ExecutorKind.Ssh,
        Tags = new[] { "recon", "enum", "autorecon", "mass", "cidr", "range" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "target", Label = "CIDR or host", Type = ParameterType.Target, Required = true,
                Help = "e.g. 192.168.50.0/24 (discovered first) or a single host." },
        new() { Key = "timing", Label = "Timing (-T)", Type = ParameterType.Choice, Options = new[] { "0","1","2","3","4","5" }, Default = "4" },
        new() { Key = "maxHosts", Label = "Max hosts", Type = ParameterType.Number, Default = "32" },
        new() { Key = "webDirs", Label = "Web dir brute", Type = ParameterType.Bool, Default = false },
        new() { Key = "webWordlist", Label = "Dir wordlist (on host)", Type = ParameterType.Text, Default = "/usr/share/wordlists/dirb/common.txt" },
        new() { Key = "nikto", Label = "Nikto (slow)", Type = ParameterType.Bool, Default = false },
        new() { Key = "smbEnum", Label = "SMB enum", Type = ParameterType.Bool, Default = true },
    };

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var target = ctx.Target ?? ctx.Get("target");
        if (string.IsNullOrWhiteSpace(target)) { run.Error = "No target."; return run; }
        var t = (ctx.Get("timing") ?? "4")[..1];
        int maxHosts = ctx.GetInt("maxHosts", 32);

        // discover live hosts for a CIDR/range; single host used directly
        List<string> hosts;
        if (target.Contains('/') || target.Contains('-'))
        {
            output.Report($"[massrecon] discovering {target}…");
            var disc = await ctx.Executor.RunAsync($"nmap -sn -T{t} -oG - {target}", null, output, ct);
            hosts = Regex.Matches(disc.StdOut, @"Host:\s+(?<ip>\d{1,3}(?:\.\d{1,3}){3}).*Status:\s+Up", RegexOptions.IgnoreCase)
                        .Select(m => m.Groups["ip"].Value).Distinct().Take(maxHosts).ToList();
        }
        else hosts = new() { target };

        output.Report($"[massrecon] {hosts.Count} host(s) to enumerate");
        run.Findings.Add(new Finding { Title = $"{hosts.Count} live host(s) in {target}", Severity = Severity.Info,
            Category = "Discovery", Source = "massrecon", Target = target, Description = string.Join(", ", hosts) });

        var inner = new AutoReconTool();
        int i = 0;
        foreach (var host in hosts)
        {
            ct.ThrowIfCancellationRequested();
            i++;
            output.Report($"[massrecon] ({i}/{hosts.Count}) AutoRecon {host}");
            var ctx2 = new ToolContext
            {
                Executor = ctx.Executor, Target = host,
                Values = new Dictionary<string, string?>
                {
                    ["target"] = host, ["timing"] = ctx.Get("timing") ?? "4", ["fullPorts"] = "false",
                    ["webDirs"] = ctx.GetBool("webDirs") ? "true" : "false",
                    ["webWordlist"] = ctx.Get("webWordlist") ?? "/usr/share/wordlists/dirb/common.txt",
                    ["nikto"] = ctx.GetBool("nikto") ? "true" : "false",
                    ["smbEnum"] = ctx.GetBool("smbEnum") ? "true" : "false",
                }
            };
            try { var r = await inner.ExecuteAsync(ctx2, output, ct); run.Findings.AddRange(r.Findings); }
            catch (Exception ex) { output.Report($"[massrecon] {host}: {ex.Message}"); }
        }

        output.Report($"[massrecon] done — {run.Findings.Count} findings across {hosts.Count} host(s)");
        return run;
    }
}
