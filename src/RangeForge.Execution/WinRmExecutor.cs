using System.Diagnostics;
using System.Text;
using RangeForge.Core.Abstractions;

namespace RangeForge.Execution;

public sealed class WinRmSettings
{
    public required string Host { get; init; }
    public required string Username { get; init; }
    public string? Password { get; init; }
}

/// <summary>
/// Runs commands on a remote Windows host over WinRM (PowerShell remoting), by driving
/// the local powershell.exe with Invoke-Command. Uses -EncodedCommand so no quoting of
/// the credential/command is needed. Requires WinRM enabled on the target and the target
/// in the local TrustedHosts (for workgroup) or a domain trust.
/// </summary>
public sealed class WinRmExecutor : ICommandExecutor
{
    private readonly WinRmSettings _s;
    public string Name { get; }

    public WinRmExecutor(WinRmSettings settings, string name = "WinRM") { _s = settings; Name = name; }

    private static string B64(string s) => Convert.ToBase64String(Encoding.Unicode.GetBytes(s));

    private string BuildEncodedWrapper(string innerCommand)
    {
        // The whole wrapper is UTF-16LE base64 for powershell -EncodedCommand.
        var wrapper =
            "$ErrorActionPreference='Stop';" +
            $"$u='{_s.Username.Replace("'", "''")}';" +
            $"$p=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{B64(_s.Password ?? "")}'));" +
            "$sec=ConvertTo-SecureString $p -AsPlainText -Force;" +
            "$cred=New-Object System.Management.Automation.PSCredential($u,$sec);" +
            $"$cmd=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{B64(innerCommand)}'));" +
            $"Invoke-Command -ComputerName '{_s.Host}' -Credential $cred -ScriptBlock ([ScriptBlock]::Create($cmd))";
        return B64(wrapper);
    }

    public async Task<CommandResult> RunAsync(string command, IEnumerable<string>? stdinLines = null,
        IProgress<string>? onOutput = null, CancellationToken ct = default)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            Arguments = "-NoProfile -NonInteractive -EncodedCommand " + BuildEncodedWrapper(command),
            RedirectStandardOutput = true, RedirectStandardError = true,
            UseShellExecute = false, CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8,
        };
        using var proc = new Process { StartInfo = psi };
        var sbOut = new StringBuilder(); var sbErr = new StringBuilder();
        proc.OutputDataReceived += (_, e) => { if (e.Data != null) { sbOut.AppendLine(e.Data); onOutput?.Report(e.Data); } };
        proc.ErrorDataReceived += (_, e) => { if (e.Data != null) { sbErr.AppendLine(e.Data); onOutput?.Report(e.Data); } };

        proc.Start(); proc.BeginOutputReadLine(); proc.BeginErrorReadLine();
        try { await proc.WaitForExitAsync(ct); }
        catch (OperationCanceledException)
        {
            try { proc.Kill(true); } catch { }
            return new CommandResult { CommandLine = "winrm:" + command, ExitCode = -1, TimedOut = true,
                StdOut = sbOut.ToString(), StdErr = sbErr.ToString() };
        }
        return new CommandResult { CommandLine = "winrm:" + command, ExitCode = proc.ExitCode,
            StdOut = sbOut.ToString(), StdErr = sbErr.ToString() };
    }

    public async Task<bool> TestConnectionAsync(CancellationToken ct = default)
    {
        var r = await RunAsync("hostname", null, null, ct);
        return r.ExitCode == 0 && !string.IsNullOrWhiteSpace(r.StdOut);
    }
}
