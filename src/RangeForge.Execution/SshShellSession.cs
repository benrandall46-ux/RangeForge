using System.Text;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace RangeForge.Execution;

/// <summary>
/// An interactive SSH shell (PTY) to a remote host — the backend for the guided Kali terminal.
/// Unlike <see cref="SshExecutor"/> (one command per connection), this keeps a persistent shell
/// open so the operator can type commands and watch long-running / interactive tools live.
/// Output arrives via <see cref="Output"/>; input goes in with <see cref="SendLine"/> / <see cref="SendCtrlC"/>.
/// </summary>
public sealed class SshShellSession : IDisposable
{
    private readonly SshSettings _s;
    private SshClient? _client;
    private ShellStream? _shell;

    /// <summary>Raised (off the UI thread) with each chunk of shell output.</summary>
    public event Action<string>? Output;
    /// <summary>Raised when the connection drops or the shell closes; argument is a short reason.</summary>
    public event Action<string>? Closed;

    public bool Connected => _client?.IsConnected == true && _shell is not null;

    public SshShellSession(SshSettings s) => _s = s;

    private ConnectionInfo BuildConnectionInfo()
    {
        ConnectionInfo ci;
        if (!string.IsNullOrWhiteSpace(_s.PrivateKeyPath))
        {
            var key = string.IsNullOrEmpty(_s.PrivateKeyPassphrase)
                ? new PrivateKeyFile(_s.PrivateKeyPath)
                : new PrivateKeyFile(_s.PrivateKeyPath, _s.PrivateKeyPassphrase);
            ci = new ConnectionInfo(_s.Host, _s.Port, _s.Username, new PrivateKeyAuthenticationMethod(_s.Username, key));
        }
        else
        {
            ci = new ConnectionInfo(_s.Host, _s.Port, _s.Username, new PasswordAuthenticationMethod(_s.Username, _s.Password ?? ""));
        }
        ci.Timeout = TimeSpan.FromSeconds(15);
        return ci;
    }

    public async Task ConnectAsync(CancellationToken ct = default)
    {
        _client = new SshClient(BuildConnectionInfo());
        _client.ErrorOccurred += (_, e) => Closed?.Invoke(e.Exception?.Message ?? "connection error");
        await Task.Run(() => _client.Connect(), ct);
        _shell = _client.CreateShellStream("xterm-256color", 200, 50, 1000, 600, 8192);
        _shell.DataReceived += OnData;
        _shell.Closed += (_, __) => Closed?.Invoke("shell closed");
    }

    private void OnData(object? sender, ShellDataEventArgs e)
    {
        if (e.Data is { Length: > 0 }) Output?.Invoke(Encoding.UTF8.GetString(e.Data));
    }

    public void SendLine(string line)
    {
        if (_shell is null) return;
        _shell.Write(line + "\n");
        _shell.Flush();
    }

    /// <summary>Send Ctrl-C (0x03) to interrupt a running command.</summary>
    public void SendCtrlC()
    {
        if (_shell is null) return;
        _shell.Write("\x03");
        _shell.Flush();
    }

    public void Dispose()
    {
        try { if (_shell is not null) { _shell.DataReceived -= OnData; _shell.Dispose(); } } catch { /* best effort */ }
        try { _client?.Disconnect(); _client?.Dispose(); } catch { /* best effort */ }
        _shell = null;
        _client = null;
    }
}
