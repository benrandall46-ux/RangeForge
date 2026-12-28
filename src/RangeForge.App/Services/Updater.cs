using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Reflection;
using System.Text.Json;

namespace RangeForge.App.Services;

/// <summary>
/// Lightweight auto-update: reads a version manifest (JSON) from a configurable URL or
/// UNC/file path, compares to the running version, and can download + launch the new
/// installer. Manifest shape: { "version": "1.5.2", "url": "…/RangeForge-Setup-1.5.2.exe", "notes": "…" }.
///
/// The version it compares against comes from the running assembly's informational
/// version (Directory.Build.props at the repo root), so a release is just:
///   1) bump &lt;Version&gt; in Directory.Build.props,
///   2) run build\publish.ps1 -Release (publishes the installer + updates latest.json).
/// </summary>
public static class Updater
{
    /// <summary>Default manifest URL (raw.githubusercontent.com → latest.json). Empty string means
    /// "no source configured" — Settings → Update manifest URL overrides it.</summary>
    public const string DefaultManifestUrl =
        "https://raw.githubusercontent.com/benrandall46-ux/RangeForge/main/latest.json";

    /// <summary>Running version, read from the assembly at startup (Directory.Build.props sets it).</summary>
    public static string CurrentVersion { get; } = ReadAssemblyVersion();

    private static string ReadAssemblyVersion()
    {
        var asm = Assembly.GetExecutingAssembly();
        var info = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(info))
        {
            // Strip +commit-hash suffix if the SDK appended one.
            var plus = info.IndexOf('+');
            return (plus > 0 ? info[..plus] : info);
        }
        var v = asm.GetName().Version;
        return v is null ? "0.0.0" : $"{v.Major}.{v.Minor}.{v.Build}";
    }

    public sealed record UpdateInfo(bool Available, string Latest, string? Url, string? Notes, string Message);

    public static async Task<UpdateInfo> CheckAsync(string? source, CancellationToken ct = default)
    {
        var src = string.IsNullOrWhiteSpace(source) ? DefaultManifestUrl : source.Trim();
        if (string.IsNullOrWhiteSpace(src))
            return new(false, CurrentVersion, null, null, "No update source configured (Settings).");
        try
        {
            string json;
            if (src.StartsWith("http", StringComparison.OrdinalIgnoreCase))
            {
                using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
                http.DefaultRequestHeaders.UserAgent.ParseAdd($"RangeForge/{CurrentVersion}");
                json = await http.GetStringAsync(src, ct);
            }
            else json = await File.ReadAllTextAsync(src, ct);

            using var doc = JsonDocument.Parse(json);
            var latest = doc.RootElement.GetProperty("version").GetString() ?? CurrentVersion;
            var url = doc.RootElement.TryGetProperty("url", out var u) ? u.GetString() : null;
            var notes = doc.RootElement.TryGetProperty("notes", out var n) ? n.GetString() : null;
            bool newer = CompareVersions(latest, CurrentVersion) > 0;
            return new(newer, latest, url, notes,
                newer ? $"Update available: {latest} (current {CurrentVersion})." : $"Up to date ({CurrentVersion}).");
        }
        catch (Exception ex) { return new(false, CurrentVersion, null, null, "Update check failed: " + ex.Message); }
    }

    /// <summary>Downloads the installer to a temp path and launches it; returns the path.</summary>
    public static async Task<string> DownloadAndRunAsync(string url, CancellationToken ct = default)
    {
        var dest = Path.Combine(Path.GetTempPath(), $"RangeForge-Setup-{Guid.NewGuid():N}.exe");
        if (url.StartsWith("http", StringComparison.OrdinalIgnoreCase))
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(10) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd($"RangeForge/{CurrentVersion}");
            var bytes = await http.GetByteArrayAsync(url, ct);
            await File.WriteAllBytesAsync(dest, bytes, ct);
        }
        else File.Copy(url, dest, true);

        Process.Start(new ProcessStartInfo(dest) { UseShellExecute = true });
        return dest;
    }

    private static int CompareVersions(string a, string b)
    {
        Version.TryParse(a, out var va); Version.TryParse(b, out var vb);
        return (va ?? new Version(0, 0)).CompareTo(vb ?? new Version(0, 0));
    }
}
