using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace RangeForge.App.Services;

/// <summary>One SSH execution target (e.g. a Kali box). Secrets DPAPI-encrypted at rest.</summary>
public sealed class SshHostConfig
{
    public string Name { get; set; } = "";
    /// <summary>ssh | winrm — how RangeForge connects to this host.</summary>
    public string Kind { get; set; } = "ssh";
    public string Host { get; set; } = "";
    public int Port { get; set; } = 22;
    public string Username { get; set; } = "";
    public string AuthMethod { get; set; } = "password";   // key | password
    public string? PrivateKeyPath { get; set; }
    [JsonIgnore] public string Password { get; set; } = "";
    public string? PasswordEnc { get; set; }
    [JsonIgnore] public string KeyPassphrase { get; set; } = "";
    public string? KeyPassphraseEnc { get; set; }
}

/// <summary>
/// Local app config. Secrets (SQL password, per-host SSH creds) are encrypted at rest
/// with Windows DPAPI (per-user), so nothing sensitive is cleartext or committed.
/// Stored under %APPDATA%\RangeForge\appsettings.local.json.
/// </summary>
public sealed class AppConfig
{
    // ----- SQL -----
    public string SqlServer { get; set; } = "";
    public string SqlDatabase { get; set; } = "RangeForge";
    public bool SqlIntegratedSecurity { get; set; } = false;
    public string SqlUser { get; set; } = "";
    [JsonIgnore] public string SqlPassword { get; set; } = "";
    public string? SqlPasswordEnc { get; set; }
    public bool SqlTrustServerCertificate { get; set; } = true;

    // ----- SSH hosts (multiple) -----
    public List<SshHostConfig> SshHosts { get; set; } = new();

    /// <summary>Remote base dir where plugin scripts are deployed on SSH hosts.</summary>
    public string RemotePluginRoot { get; set; } = "~/rangeforge";

    /// <summary>Extra documentation folders indexed by the Docs tab (beyond repo docs/).</summary>
    public List<string> DocsRoots { get; set; } = new();

    /// <summary>Update manifest URL or file/UNC path (see Updater). Optional.</summary>
    public string UpdateSource { get; set; } = "";

    /// <summary>Proxy match/replace rules (persisted).</summary>
    public List<RangeForge.Execution.Proxy.MatchReplaceRule> ProxyRules { get; set; } = new();

    /// <summary>BeEF: auto-run this JS on each newly hooked browser (lab only).</summary>
    public bool BeefAutorunEnabled { get; set; } = false;
    public string BeefAutorunJs { get; set; } = "";

    /// <summary>Attack box IP (LHOST) used to fill payload templates. Detect from a host or set manually.</summary>
    public string AttackIp { get; set; } = "";
    public string AttackLport { get; set; } = "4444";

    /// <summary>Report author / operator name shown on generated OSCP-style reports.</summary>
    public string OperatorName { get; set; } = "";

    /// <summary>Optional OSINT provider API keys (numverify, shodan, censys_id, censys_secret, …), DPAPI-encrypted at rest.</summary>
    [JsonIgnore] public Dictionary<string, string> OsintKeys { get; set; } = new();
    public string? OsintKeysEnc { get; set; }

    /// <summary>GPU acceleration: hashcat backend device IDs to use (comma list, e.g. "1,2"). Blank = all/auto.</summary>
    public string SelectedGpuIds { get; set; } = "";
    /// <summary>When the selected IDs came from the CUDA-only backend, pass --backend-ignore-opencl so IDs line up.</summary>
    public bool GpuIgnoreOpenCL { get; set; } = true;

    public SshHostConfig? FindHost(string name) =>
        SshHosts.FirstOrDefault(h => string.Equals(h.Name, name, StringComparison.OrdinalIgnoreCase));

    // ---------------------------------------------------------------

    public string BuildConnectionString()
    {
        var sb = new StringBuilder();
        sb.Append($"Server={SqlServer};Database={SqlDatabase};");
        if (SqlIntegratedSecurity) sb.Append("Integrated Security=SSPI;");
        else sb.Append($"User Id={SqlUser};Password={SqlPassword};");
        sb.Append("Encrypt=True;");
        if (SqlTrustServerCertificate) sb.Append("TrustServerCertificate=True;");
        return sb.ToString();
    }

    public string BuildMasterConnectionString()
        => BuildConnectionString().Replace($"Database={SqlDatabase};", "Database=master;");

    // ---------- persistence ----------

    private static string Dir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "RangeForge");
    private static string Path_ => Path.Combine(Dir, "appsettings.local.json");

    public static AppConfig Load()
    {
        try
        {
            if (!File.Exists(Path_)) return new AppConfig();
            var cfg = JsonSerializer.Deserialize<AppConfig>(File.ReadAllText(Path_)) ?? new AppConfig();
            cfg.SqlPassword = Unprotect(cfg.SqlPasswordEnc);
            foreach (var h in cfg.SshHosts)
            {
                h.Password = Unprotect(h.PasswordEnc);
                h.KeyPassphrase = Unprotect(h.KeyPassphraseEnc);
            }
            try
            {
                cfg.OsintKeys = string.IsNullOrEmpty(cfg.OsintKeysEnc)
                    ? new()
                    : JsonSerializer.Deserialize<Dictionary<string, string>>(Unprotect(cfg.OsintKeysEnc)) ?? new();
            }
            catch { cfg.OsintKeys = new(); }
            return cfg;
        }
        catch { return new AppConfig(); }
    }

    public void Save()
    {
        Directory.CreateDirectory(Dir);
        SqlPasswordEnc = Protect(SqlPassword);
        foreach (var h in SshHosts)
        {
            h.PasswordEnc = Protect(h.Password);
            h.KeyPassphraseEnc = Protect(h.KeyPassphrase);
        }
        var keys = OsintKeys.Where(kv => !string.IsNullOrWhiteSpace(kv.Value)).ToDictionary(kv => kv.Key, kv => kv.Value);
        OsintKeysEnc = keys.Count > 0 ? Protect(JsonSerializer.Serialize(keys)) : null;
        var json = JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(Path_, json);
    }

    private static string? Protect(string? plain)
    {
        if (string.IsNullOrEmpty(plain)) return null;
        var bytes = ProtectedData.Protect(Encoding.UTF8.GetBytes(plain), null, DataProtectionScope.CurrentUser);
        return Convert.ToBase64String(bytes);
    }

    private static string Unprotect(string? enc)
    {
        if (string.IsNullOrEmpty(enc)) return "";
        try
        {
            var bytes = ProtectedData.Unprotect(Convert.FromBase64String(enc), null, DataProtectionScope.CurrentUser);
            return Encoding.UTF8.GetString(bytes);
        }
        catch { return ""; }
    }
}
