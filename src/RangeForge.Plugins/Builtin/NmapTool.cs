using System.Text.RegularExpressions;
using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// Built-in nmap wrapper. Exposes target, timing (-T0..-T5), port spec, and a few
/// common toggles as a form, then runs nmap on the chosen executor (normally Kali)
/// and parses open ports into findings.
/// </summary>
public sealed class NmapTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "nmap",
        Name = "Nmap Scan",
        Category = ToolCategory.Network,
        Description = "Port/service scan via nmap with selectable timing template.",
        Runner = "binary",
        DefaultExecutor = ExecutorKind.Ssh,
        Tags = new[] { "nmap", "recon", "port", "network", "scan" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "target", Label = "Target", Type = ParameterType.Target, Required = true,
                Help = "IP, host, or CIDR. Checked against the active scope profile." },
        new() { Key = "timing", Label = "Timing (-T)", Type = ParameterType.Choice,
                Options = new[] { "0 (paranoid)","1 (sneaky)","2 (polite)","3 (normal)","4 (aggressive)","5 (insane)" },
                Default = "3 (normal)", Help = "Lower = slower/stealthier, higher = faster/louder." },
        new() { Key = "ports", Label = "Ports", Type = ParameterType.PortSpec, Default = "",
                Help = "e.g. 80,443 or 1-1024 or - for all. Blank = nmap default top-1000." },
        new() { Key = "serviceVersion", Label = "Service/Version (-sV)", Type = ParameterType.Bool, Default = true },
        new() { Key = "osDetect", Label = "OS detection (-O)", Type = ParameterType.Bool, Default = false },
        new() { Key = "defaultScripts", Label = "Default scripts (-sC)", Type = ParameterType.Bool, Default = false },
        new() { Key = "extra", Label = "Extra flags", Type = ParameterType.Text, Default = "",
                Help = "Any additional nmap flags, passed as-is." },
    };

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var target = ctx.Target ?? ctx.Get("target");
        if (string.IsNullOrWhiteSpace(target))
        {
            run.Error = "No target."; return run;
        }

        var flags = new List<string> { "nmap" };
        var timing = (ctx.Get("timing") ?? "3")[..1];      // first char is the digit
        flags.Add($"-T{timing}");
        var ports = ctx.Get("ports");
        if (!string.IsNullOrWhiteSpace(ports)) flags.Add($"-p {ports}");
        if (ctx.GetBool("serviceVersion")) flags.Add("-sV");
        if (ctx.GetBool("osDetect")) flags.Add("-O");
        if (ctx.GetBool("defaultScripts")) flags.Add("-sC");
        var extra = ctx.Get("extra");
        if (!string.IsNullOrWhiteSpace(extra)) flags.Add(extra);
        flags.Add(target);

        var command = string.Join(' ', flags);
        run.CommandLine = command;
        output.Report($"[exec:{ctx.Executor.Name}] {command}");

        var result = await ctx.Executor.RunAsync(command, null, output, ct);
        run.ExitCode = result.ExitCode;
        run.StdOut = result.StdOut;
        run.StdErr = result.StdErr;
        if (result.TimedOut) run.Error = "nmap timed out.";

        ParseOpenPorts(result.StdOut, target, run);
        return run;
    }

    // Lines like: "22/tcp open ssh OpenSSH 8.2p1"
    private static readonly Regex PortRx =
        new(@"^(?<port>\d+)\/(?<proto>tcp|udp)\s+open\s+(?<svc>\S+)?\s*(?<ver>.*)$",
            RegexOptions.Compiled | RegexOptions.Multiline);

    private static void ParseOpenPorts(string stdout, string target, ToolRun run)
    {
        foreach (Match m in PortRx.Matches(stdout))
        {
            var port = m.Groups["port"].Value;
            var proto = m.Groups["proto"].Value;
            var svc = m.Groups["svc"].Value;
            var ver = m.Groups["ver"].Value.Trim();
            run.Findings.Add(new Finding
            {
                Title = $"Open {proto}/{port} {svc}".Trim(),
                Severity = Severity.Info,
                Category = "Open Port",
                Source = "nmap",
                Target = target,
                Description = string.IsNullOrEmpty(ver) ? svc : $"{svc} {ver}",
                ReproSteps = $"nmap -p {port} -sV {target}"
            });
        }
    }
}
