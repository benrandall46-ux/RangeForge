using System.Diagnostics;
using System.Text;
using RangeForge.Core.Abstractions;

namespace RangeForge.Execution;

/// <summary>Runs commands on the local Windows machine via cmd.exe.</summary>
public sealed class LocalExecutor : ICommandExecutor
{
    public string Name => "Local";

    public async Task<CommandResult> RunAsync(
        string command,
        IEnumerable<string>? stdinLines = null,
        IProgress<string>? onOutput = null,
        CancellationToken ct = default)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "cmd.exe",
            Arguments = "/c " + command,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };

        using var proc = new Process { StartInfo = psi };
        var sbOut = new StringBuilder();
        var sbErr = new StringBuilder();

        proc.OutputDataReceived += (_, e) => { if (e.Data != null) { sbOut.AppendLine(e.Data); onOutput?.Report(e.Data); } };
        proc.ErrorDataReceived += (_, e) => { if (e.Data != null) { sbErr.AppendLine(e.Data); onOutput?.Report(e.Data); } };

        proc.Start();
        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();

        if (stdinLines != null)
        {
            foreach (var line in stdinLines)
                await proc.StandardInput.WriteLineAsync(line);
        }
        proc.StandardInput.Close();

        try { await proc.WaitForExitAsync(ct); }
        catch (OperationCanceledException)
        {
            try { proc.Kill(true); } catch { /* best effort */ }
            return new CommandResult { CommandLine = command, ExitCode = -1, TimedOut = true,
                StdOut = sbOut.ToString(), StdErr = sbErr.ToString() };
        }

        return new CommandResult
        {
            CommandLine = command,
            ExitCode = proc.ExitCode,
            StdOut = sbOut.ToString(),
            StdErr = sbErr.ToString()
        };
    }

    public Task<bool> TestConnectionAsync(CancellationToken ct = default) => Task.FromResult(true);
}
