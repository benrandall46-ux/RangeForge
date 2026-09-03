using System.Text;
using Renci.SshNet;
using Renci.SshNet.Common;
using RangeForge.Core.Abstractions;

namespace RangeForge.Execution;

/// <summary>Connection settings for the Kali box. Secrets come from DPAPI-protected config.</summary>
public sealed class SshSettings
{
    public required string Host { get; init; }
    public int Port { get; init; } = 22;
    public required string Username { get; init; }
    public string? Password { get; init; }
    public string? PrivateKeyPath { get; init; }
    public string? PrivateKeyPassphrase { get; init; }
}

/// <summary>
/// Runs commands on a remote host (Kali) over SSH. Opens a fresh connection per
/// command and streams output line-by-line. Supports key or password auth.
/// </summary>
public sealed class SshExecutor : ICommandExecutor
{
    private readonly SshSettings _s;
    public string Name => "Kali";

    public SshExecutor(SshSettings settings) => _s = settings;

    private ConnectionInfo BuildConnectionInfo()
    {
        if (!string.IsNullOrWhiteSpace(_s.PrivateKeyPath))
        {
            var key = string.IsNullOrEmpty(_s.PrivateKeyPassphrase)
                ? new PrivateKeyFile(_s.PrivateKeyPath)
                : new PrivateKeyFile(_s.PrivateKeyPath, _s.PrivateKeyPassphrase);
            return new ConnectionInfo(_s.Host, _s.Port, _s.Username,
                new PrivateKeyAuthenticationMethod(_s.Username, key));
        }
        return new ConnectionInfo(_s.Host, _s.Port, _s.Username,
            new PasswordAuthenticationMethod(_s.Username, _s.Password ?? ""));
    }

    public async Task<CommandResult> RunAsync(
        string command,
        IEnumerable<string>? stdinLines = null,
        IProgress<string>? onOutput = null,
        CancellationToken ct = default)
    {
        // Feed interactive input() prompts by piping answers in via a heredoc-free approach:
        // echo answers | command. Keeps the original scripts unmodified.
        string finalCommand = command;
        if (stdinLines != null)
        {
            var joined = string.Join("\\n", stdinLines);
            if (joined.Length > 0)
                finalCommand = $"printf '{joined}\\n' | {command}";
        }

        using var client = new SshClient(BuildConnectionInfo());
        var sbOut = new StringBuilder();
        var sbErr = new StringBuilder();

        await Task.Run(() => client.Connect(), ct);
        try
        {
            using var cmd = client.CreateCommand(finalCommand);
            cmd.CommandTimeout = TimeSpan.FromHours(2);
            var asyncResult = cmd.BeginExecute();

            using var reader = new StreamReader(cmd.OutputStream, Encoding.UTF8);
            while (!asyncResult.IsCompleted || !reader.EndOfStream)
            {
                ct.ThrowIfCancellationRequested();
                var line = await reader.ReadLineAsync(ct);
                if (line != null) { sbOut.AppendLine(line); onOutput?.Report(line); }
                else await Task.Delay(50, ct);
            }
            cmd.EndExecute(asyncResult);

            if (!string.IsNullOrEmpty(cmd.Error))
            {
                sbErr.Append(cmd.Error);
                foreach (var l in cmd.Error.Split('\n')) if (l.Length > 0) onOutput?.Report(l);
            }

            return new CommandResult
            {
                CommandLine = finalCommand,
                ExitCode = cmd.ExitStatus ?? 0,
                StdOut = sbOut.ToString(),
                StdErr = sbErr.ToString()
            };
        }
        finally
        {
            if (client.IsConnected) client.Disconnect();
        }
    }

    public async Task<bool> TestConnectionAsync(CancellationToken ct = default)
    {
        try
        {
            using var client = new SshClient(BuildConnectionInfo());
            await Task.Run(() => client.Connect(), ct);
            var ok = client.IsConnected;
            client.Disconnect();
            return ok;
        }
        catch { return false; }
    }
}
