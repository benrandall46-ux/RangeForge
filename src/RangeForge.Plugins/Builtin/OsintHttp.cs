using System.Net.Http;

namespace RangeForge.Plugins.Builtin;

/// <summary>Shared HTTP helper for the local (key-less) OSINT tools.</summary>
internal static class OsintHttp
{
    public static HttpClient New(int timeoutSeconds = 20)
    {
        var http = new HttpClient { Timeout = TimeSpan.FromSeconds(timeoutSeconds) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("RangeForge/1.0 (+OSINT)");
        return http;
    }

    public static async Task<string?> GetJson(HttpClient http, string url, CancellationToken ct)
    {
        try
        {
            using var resp = await http.GetAsync(url, ct);
            if (!resp.IsSuccessStatusCode) return null;
            return await resp.Content.ReadAsStringAsync(ct);
        }
        catch { return null; }
    }
}
