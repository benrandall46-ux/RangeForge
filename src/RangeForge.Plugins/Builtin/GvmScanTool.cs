using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;
using RangeForge.Plugins.Web;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// Runs an OpenVAS/GVM vulnerability scan via the in-app GMP client and maps results to
/// findings. Requires a reachable GVM instance (remote GMP TLS listener enabled). In-process
/// (ignores the SSH executor). Scope-checked. Authorized targets only.
/// </summary>
public sealed class GvmScanTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "gvm",
        Name = "OpenVAS / GVM Scan",
        Category = ToolCategory.Network,
        Description = "Authenticated vuln scan via a GVM/OpenVAS appliance (GMP over TLS).",
        Runner = "builtin",
        DefaultExecutor = ExecutorKind.Local,
        Tags = new[] { "openvas", "gvm", "vuln", "cvss", "scan" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "target", Label = "Target (host/IP/CIDR)", Type = ParameterType.Target, Required = true },
        new() { Key = "gvmHost", Label = "GVM host", Type = ParameterType.Text, Required = true,
                Help = "The Greenbone/GVM appliance address (e.g. 192.168.50.93). Needs GVM set up + GMP on 9390 — see the GVM page in the Docs tab." },
        new() { Key = "gvmPort", Label = "GMP port", Type = ParameterType.Number, Default = "9390" },
        new() { Key = "gvmUser", Label = "GVM user", Type = ParameterType.Text, Required = true },
        new() { Key = "gvmPass", Label = "GVM password", Type = ParameterType.Secret, Required = true },
        new() { Key = "maxWait", Label = "Max wait (minutes)", Type = ParameterType.Number, Default = "30" },
    };

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var target = ctx.Target ?? ctx.Get("target");
        var host = ctx.Get("gvmHost");
        if (string.IsNullOrWhiteSpace(target) || string.IsNullOrWhiteSpace(host))
        { run.Error = "Target and GVM host required."; return run; }
        int port = ctx.GetInt("gvmPort", 9390);
        int maxWait = ctx.GetInt("maxWait", 30) * 60;

        run.CommandLine = $"gvm scan {target} via {host}:{port}";
        using var gmp = new GmpClient();
        try
        {
            output.Report($"[gvm] connecting to {host}:{port}…");
            await gmp.ConnectAsync(host, port, ct);
        }
        catch (Exception ex)
        {
            run.Error = $"GVM not reachable at {host}:{port} ({ex.Message}). " +
                        "Set up GVM and expose GMP over TLS on 9390 — see the GVM page in the Docs tab (Kali: gvm-setup, then a socat TLS bridge to gvmd's socket).";
            output.Report("[gvm] " + run.Error);
            return run;
        }

        try
        {
            if (!await gmp.AuthenticateAsync(ctx.Get("gvmUser") ?? "", ctx.Get("gvmPass") ?? "", ct))
            { run.Error = "GVM authentication failed."; output.Report("[gvm] auth failed"); return run; }
            output.Report("[gvm] authenticated");

            var findings = await gmp.ScanAsync(target, GmpClient.FullAndFastConfig, GmpClient.OpenVasScanner, maxWait, output, ct);
            run.Findings.AddRange(findings);
            output.Report($"[gvm] {findings.Count} findings");
        }
        catch (OperationCanceledException) { run.Error = "Canceled."; }
        catch (Exception ex) { run.Error = ex.Message; output.Report("[gvm] error: " + ex.Message); }
        return run;
    }
}
