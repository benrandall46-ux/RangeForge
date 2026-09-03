using Renci.SshNet;

namespace RangeForge.Execution;

/// <summary>
/// Uploads local plugin folders to an SSH host over SFTP so python/script tools can
/// run remotely. Mirrors plugins/&lt;id&gt;/… to &lt;remoteRoot&gt;/&lt;id&gt;/….
/// </summary>
public sealed class SshDeployer
{
    private readonly SshSettings _s;
    public SshDeployer(SshSettings settings) => _s = settings;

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

    /// <summary>
    /// Uploads every immediate subfolder of <paramref name="localPluginsRoot"/> to
    /// <paramref name="remoteRoot"/> (leading "~/" is stripped; SFTP starts in home).
    /// Returns the number of files uploaded.
    /// </summary>
    public async Task<int> DeployAsync(string localPluginsRoot, string remoteRoot,
        IProgress<string>? log = null, CancellationToken ct = default)
    {
        var baseRemote = remoteRoot.TrimStart('~', '/');   // "~/rangeforge" -> "rangeforge"
        if (baseRemote.Length == 0) baseRemote = "rangeforge";

        using var sftp = new SftpClient(BuildConnectionInfo());
        await Task.Run(() => sftp.Connect(), ct);
        int count = 0;
        try
        {
            EnsureDir(sftp, baseRemote);
            foreach (var dir in Directory.EnumerateDirectories(localPluginsRoot))
            {
                ct.ThrowIfCancellationRequested();
                var id = Path.GetFileName(dir);
                var remoteDir = $"{baseRemote}/{id}";
                EnsureDir(sftp, remoteDir);
                foreach (var file in Directory.EnumerateFiles(dir))
                {
                    var remotePath = $"{remoteDir}/{Path.GetFileName(file)}";
                    using var fs = File.OpenRead(file);
                    sftp.UploadFile(fs, remotePath, canOverride: true);
                    count++;
                    log?.Report($"  uploaded {id}/{Path.GetFileName(file)}");
                }
            }
        }
        finally { if (sftp.IsConnected) sftp.Disconnect(); }
        return count;
    }

    /// <summary>Uploads text content to a remote path (leading "~/" stripped; SFTP starts in home).</summary>
    public async Task UploadTextAsync(string remotePath, string content, CancellationToken ct = default)
    {
        var rel = remotePath.TrimStart('~', '/');
        using var sftp = new SftpClient(BuildConnectionInfo());
        await Task.Run(() => sftp.Connect(), ct);
        try
        {
            var dir = rel.Contains('/') ? rel[..rel.LastIndexOf('/')] : "";
            if (dir.Length > 0) EnsureDir(sftp, dir);
            using var ms = new MemoryStream(System.Text.Encoding.UTF8.GetBytes(content));
            sftp.UploadFile(ms, rel, canOverride: true);
        }
        finally { if (sftp.IsConnected) sftp.Disconnect(); }
    }

    private static void EnsureDir(SftpClient sftp, string path)
    {
        // create each path segment if missing (SFTP has no mkdir -p)
        var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var cur = "";
        foreach (var p in parts)
        {
            cur = cur.Length == 0 ? p : $"{cur}/{p}";
            try { if (!sftp.Exists(cur)) sftp.CreateDirectory(cur); }
            catch { /* exists / race — ignore */ }
        }
    }
}
