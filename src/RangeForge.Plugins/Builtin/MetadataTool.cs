using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// Document metadata OSINT: downloads a public file (PDF/Office/image) and runs exiftool on it
/// (on Kali), surfacing author/creator/software and GPS/location leakage. Passive OSINT — the
/// file's own host serves it; the target is never contacted by us.
/// </summary>
public sealed class MetadataTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "doc-metadata",
        Name = "Document Metadata (exiftool) (OSINT)",
        Category = ToolCategory.Osint,
        Description = "Download a public document/image and extract its metadata (author, software, GPS) via exiftool.",
        Runner = "builtin",
        DefaultExecutor = ExecutorKind.Ssh,
        Tags = new[] { "osint", "metadata", "exiftool", "exif", "gps", "author", "passive" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "url", Label = "Document URL", Type = ParameterType.Text, Required = true,
                Help = "Direct URL to a public PDF/Office/image file." },
    };

    /// <summary>Metadata fields most useful for OSINT (author identity, tooling, location).</summary>
    private static readonly string[] Interesting =
    {
        "Author", "Creator", "Producer", "Last Modified By", "Company", "Software", "Application",
        "Create Date", "Modify Date", "Creator Tool", "GPS Position", "GPS Latitude", "GPS Longitude",
        "Make", "Camera Model Name", "Owner Name", "Host Computer", "Comment", "Title"
    };

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var url = (ctx.Get("url") ?? "").Trim();
        if (url.Length == 0 || !(url.StartsWith("http://") || url.StartsWith("https://")))
        { run.Error = "Provide a http(s) URL to a document."; return run; }

        output.Report($"[metadata] fetching + exiftool: {url}");
        var cmd = "command -v exiftool >/dev/null || { echo RF_NO_EXIFTOOL; exit 0; }; " +
                  "f=$(mktemp); " +
                  $"curl -sL --max-time 40 {Q(url)} -o \"$f\" && exiftool \"$f\" 2>&1; rm -f \"$f\"";
        var r = await ctx.Executor.RunAsync(cmd, null, output, ct);
        if (r.StdOut.Contains("RF_NO_EXIFTOOL"))
        {
            run.Error = "exiftool not installed on the host (sudo apt install libimage-exiftool-perl).";
            output.Report("[metadata] " + run.Error);
            return run;
        }

        var all = ParseExif(r.StdOut);
        if (all.Count == 0) { output.Report("[metadata] no metadata parsed (bad URL or unsupported file?)."); return run; }

        var highlights = all.Where(kv => Interesting.Any(i => kv.Key.Equals(i, StringComparison.OrdinalIgnoreCase))).ToList();
        var body = string.Join("\n", (highlights.Count > 0 ? highlights : all).Select(kv => $"{kv.Key}: {kv.Value}"));

        run.Findings.Add(new Finding
        {
            Title = $"Metadata: {ShortName(url)} ({all.Count} fields)",
            Severity = highlights.Any(kv => kv.Key.StartsWith("GPS", StringComparison.OrdinalIgnoreCase)) ? Severity.Low : Severity.Info,
            Category = "OSINT", Source = "exiftool", Target = url, Description = body
        });

        // surface an author/creator identity finding if present
        var who = all.FirstOrDefault(kv => kv.Key is "Author" or "Creator" or "Last Modified By" && kv.Value.Length > 0);
        if (!string.IsNullOrWhiteSpace(who.Value))
            run.Findings.Add(new Finding
            {
                Title = $"Document author: {who.Value}",
                Severity = Severity.Info, Category = "OSINT-Identity", Source = "exiftool", Target = url,
                Description = $"{who.Key}: {who.Value} (from {ShortName(url)})"
            });

        output.Report($"[metadata] done — {all.Count} field(s), {highlights.Count} highlighted.");
        return run;
    }

    /// <summary>exiftool prints aligned "Tag Name : value" lines.</summary>
    public static List<KeyValuePair<string, string>> ParseExif(string stdout)
    {
        var list = new List<KeyValuePair<string, string>>();
        if (string.IsNullOrEmpty(stdout)) return list;
        foreach (var raw in stdout.Replace("\r", "").Split('\n'))
        {
            var i = raw.IndexOf(':');
            if (i <= 0) continue;
            var key = raw[..i].Trim();
            var val = raw[(i + 1)..].Trim();
            if (key.Length == 0 || val.Length == 0) continue;
            // skip exiftool's own noise / http lines
            if (key.StartsWith("http", StringComparison.OrdinalIgnoreCase)) continue;
            list.Add(new KeyValuePair<string, string>(key, val));
        }
        return list;
    }

    private static string ShortName(string url)
    {
        var q = url.IndexOf('?'); if (q >= 0) url = url[..q];
        var slash = url.LastIndexOf('/');
        return slash >= 0 && slash < url.Length - 1 ? url[(slash + 1)..] : url;
    }

    private static string Q(string s) => "'" + s.Replace("'", "'\\''") + "'";
}
