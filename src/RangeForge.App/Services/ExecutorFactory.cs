using RangeForge.Core.Abstractions;
using RangeForge.Execution;

namespace RangeForge.App.Services;

/// <summary>Builds the right ICommandExecutor for a configured host (SSH or WinRM).</summary>
public static class ExecutorFactory
{
    public static ICommandExecutor Build(SshHostConfig h)
    {
        if (h.Kind.Equals("winrm", StringComparison.OrdinalIgnoreCase))
            return new WinRmExecutor(new WinRmSettings { Host = h.Host, Username = h.Username, Password = h.Password }, h.Name);

        return new SshExecutor(new SshSettings
        {
            Host = h.Host, Port = h.Port, Username = h.Username,
            Password = h.AuthMethod == "password" ? h.Password : null,
            PrivateKeyPath = h.AuthMethod == "key" ? h.PrivateKeyPath : null,
            PrivateKeyPassphrase = h.KeyPassphrase
        });
    }
}
