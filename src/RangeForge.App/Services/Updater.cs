using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Text.Json;

namespace RangeForge.App.Services;

/// <summary>
/// Lightweight auto-update: reads a version manifest (JSON) from a configurable URL or
/// UNC/file path, compares to the running version, and can download + launch the new
/// installer. Manifest shape: { "version": "1.0.1", "url": "…/RangeForge-Setup-1.0.1.exe", "notes": "…" }.
/// </summary>
public static class Updater
{
    public const string CurrentVersion = "1.1.7";

    public sealed record UpdateInfo(bool Available, string Latest, string? Url, string? Notes, string Message);

    public static async Task<UpdateInfo> CheckAsync(string? source, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(source))
            return new(false, CurrentVersion, null, null, "No update source configured (Settings).");
        try
        {
            string json;
            if (source.StartsWith("http", StringComparison.OrdinalIgnoreCase))
            {
                using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
                json = await http.GetStringAsync(source, ct);
            }
            else json = await File.ReadAllTextAsync(source, ct);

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
