using System.Text.RegularExpressions;
using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// Network credential testing (spray / brute) with hydra or crackmapexec on the executor
/// (Kali). Usernames/passwords come from single values or SQL wordlists (auto-deployed).
/// Valid logins become findings (and get auto-looted to the active target). SMB/WinRM use
/// crackmapexec; ssh/ftp/rdp/mysql use hydra. Authorized targets only; scope-checked.
/// </summary>
public sealed class CredSprayTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "credspray",
        Name = "Credential Spray / Brute",
        Category = ToolCategory.Credential,
        Description = "hydra / crackmapexec against a service using wordlists or collected creds.",
        Runner = "builtin",
        DefaultExecutor = ExecutorKind.Ssh,
        Tags = new[] { "brute", "spray", "hydra", "crackmapexec", "password", "credential" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "target", Label = "Target host/IP", Type = ParameterType.Target, Required = true },
        new() { Key = "service", Label = "Service", Type = ParameterType.Choice,
                Options = new[] { "ssh", "ftp", "rdp", "mysql", "smb", "winrm" }, Default = "ssh" },
        new() { Key = "user", Label = "Username (single)", Type = ParameterType.Text, Default = "" },
        new() { Key = "userlist", Label = "Username list (SQL/path)", Type = ParameterType.Wordlist, Default = "" },
        new() { Key = "pass", Label = "Password (single)", Type = ParameterType.Text, Default = "" },
        new() { Key = "passlist", Label = "Password list (SQL/path)", Type = ParameterType.Wordlist, Default = "" },
        new() { Key = "threads", Label = "Threads", Type = ParameterType.Number, Default = "4" },
        new() { Key = "extra", Label = "Extra flags", Type = ParameterType.Text, Default = "" },
    };

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var target = ctx.Target ?? ctx.Get("target");
        if (string.IsNullOrWhiteSpace(target)) { run.Error = "No target."; return run; }
        var svc = ctx.Get("service") ?? "ssh";
        var user = ctx.Get("user"); var ulist = ctx.Get("userlist");
        var pass = ctx.Get("pass"); var plist = ctx.Get("passlist");
        if (string.IsNullOrWhiteSpace(user) && string.IsNullOrWhiteSpace(ulist)) { run.Error = "Need a username or username list."; return run; }
        if (string.IsNullOrWhiteSpace(pass) && string.IsNullOrWhiteSpace(plist)) { run.Error = "Need a password or password list."; return run; }
        var threads = ctx.GetInt("threads", 4);
        var extra = ctx.Get("extra") ?? "";
        var exec = ctx.Executor;

        string cmd; bool cme = svc is "smb" or "winrm";
        if (cme)
        {
            var uSpec = !string.IsNullOrWhiteSpace(ulist) ? Q(ulist!) : Q(user!);
            var pSpec = !string.IsNullOrWhiteSpace(plist) ? Q(plist!) : Q(pass!);
            cmd = $"command -v crackmapexec >/dev/null || command -v cme >/dev/null || {{ echo RF_NO_ENGINE; exit 0; }}; " +
                  $"$(command -v crackmapexec || command -v cme) {svc} {Q(target)} -u {uSpec} -p {pSpec} {extra} 2>&1";
        }
        else
        {
            var userFlag = !string.IsNullOrWhiteSpace(ulist) ? $"-L {Q(ulist!)}" : $"-l {Q(user!)}";
            var passFlag = !string.IsNullOrWhiteSpace(plist) ? $"-P {Q(plist!)}" : $"-p {Q(pass!)}";
            cmd = $"command -v hydra >/dev/null || {{ echo RF_NO_ENGINE; exit 0; }}; " +
                  $"hydra {userFlag} {passFlag} -t {threads} {extra} {svc}://{Q(target)} 2>&1";
        }

        output.Report($"[credspray] {(cme ? "crackmapexec" : "hydra")} {svc} -> {target}");
        var r = await exec.RunAsync(cmd, null, output, ct);
        run.StdOut = r.StdOut;
        if (r.StdOut.Contains("RF_NO_ENGINE")) { run.Error = $"{(cme ? "crackmapexec" : "hydra")} not installed on host."; output.Report("[credspray] " + run.Error); return run; }

        int hits = 0;
        if (cme)
        {
            foreach (Match m in Regex.Matches(r.StdOut, @"\[\+\]\s*(?<cred>[^\s]+:[^\s]+)"))
            { AddCred(run, svc, target, m.Groups["cred"].Value, "crackmapexec"); hits++; }
        }
        else
        {
            foreach (Match m in Regex.Matches(r.StdOut, @"login:\s*(?<u>\S+)\s+password:\s*(?<p>\S+)", RegexOptions.IgnoreCase))
            { AddCred(run, svc, target, $"{m.Groups["u"].Value}:{m.Groups["p"].Value}", "hydra"); hits++; }
        }
        output.Report($"[credspray] {hits} valid credential(s) found");
        if (hits == 0) output.Report("[credspray] no valid credentials with this set.");
        return run;
    }

    private static void AddCred(ToolRun run, string svc, string target, string cred, string src) =>
        run.Findings.Add(new Finding
        {
            Title = $"Valid {svc} login: {cred}", Severity = Severity.High, Category = "Credential",
            Source = src, Target = target, Description = cred,
            ReproSteps = $"{svc} to {target} with {cred}"
        });

    private static string Q(string s) => "'" + s.Replace("'", "'\\''") + "'";
}
