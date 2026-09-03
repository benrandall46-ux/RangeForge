using System.IO;

namespace RangeForge.App.Services;

/// <summary>One indexed documentation file.</summary>
public sealed class DocEntry
{
    public required string FullPath { get; init; }
    public required string Root { get; init; }
    public required string Rel { get; init; }        // path relative to its root
    public required string FolderGroup { get; init; } // top folder, from the filesystem

    /// <summary>User-assigned group (from SQL DocMeta); overrides the folder group.</summary>
    public string? GroupOverride { get; set; }
    /// <summary>User tags (from SQL DocMeta).</summary>
    public List<string> Tags { get; set; } = new();

    /// <summary>Effective group used for grouping the list.</summary>
    public string Group => string.IsNullOrWhiteSpace(GroupOverride) ? FolderGroup : GroupOverride!;
    public string TagsDisplay => Tags.Count == 0 ? "" : string.Join(" · ", Tags);

    public string Display => Rel.Replace('\\', '/');
    public long Size { get; init; }
    public bool IsBinary { get; set; }
    public string? Content { get; set; }             // cached text (null if binary/unreadable)

    public string SearchBlob =>
        (Rel + "\n" + Group + "\n" + string.Join(" ", Tags) + "\n" + (Content ?? "")).ToLowerInvariant();
}

/// <summary>
/// Scans one or more docs roots for text documents. Skips binaries and very large
/// files (wordlists). Reads text content up front so search can match file bodies.
/// </summary>
public static class DocsIndex
{
    private static readonly HashSet<string> BinExt = new(StringComparer.OrdinalIgnoreCase)
    { ".exe",".dll",".swp",".png",".jpg",".jpeg",".gif",".bmp",".ico",".pdf",".zip",".gz",".7z",
      ".bin",".pyc",".o",".so",".class",".jar",".mp4",".mp3",".doc",".docx",".xls",".xlsx",
      // packet captures & other binaries — don't read as text (also avoids AV on-access noise)
      ".pcap",".pcapng",".cap",".kdbx",".raw",".img",".iso",".dmp",".lnk" };

    private const long MaxBytes = 1_500_000;   // skip huge files (e.g. fsocity.dic)

    public static List<DocEntry> Scan(IEnumerable<string> roots)
    {
        var list = new List<DocEntry>();
        foreach (var root in roots.Where(r => !string.IsNullOrWhiteSpace(r)).Distinct())
        {
            if (!Directory.Exists(root)) continue;
            var rootLabel = new DirectoryInfo(root).Name;
            foreach (var f in SafeEnumerate(root))
            {
                var ext = Path.GetExtension(f);
                if (BinExt.Contains(ext)) continue;
                long size;
                try { size = new FileInfo(f).Length; } catch { continue; }
                if (size > MaxBytes) continue;

                var rel = Path.GetRelativePath(root, f);
                var firstSep = rel.IndexOf(Path.DirectorySeparatorChar);
                var group = firstSep > 0 ? rel[..firstSep] : rootLabel;

                var e = new DocEntry { FullPath = f, Root = root, Rel = rel, FolderGroup = group, Size = size };
                try { e.Content = File.ReadAllText(f); }
                catch { e.IsBinary = true; }
                list.Add(e);
            }
        }
        return list.OrderBy(e => e.Group).ThenBy(e => e.Rel).ToList();
    }

    private static IEnumerable<string> SafeEnumerate(string root)
    {
        try { return Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories); }
        catch { return Array.Empty<string>(); }
    }
}
