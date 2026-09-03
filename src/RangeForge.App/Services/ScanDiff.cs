using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text;
using RangeForge.Core.Models;

namespace RangeForge.App.Services;

/// <summary>Compares two sets of findings (two scans of the same target) and renders an HTML delta.</summary>
public static class ScanDiff
{
    private static string Key(Finding f) => (f.Title ?? "") + " | " + (f.Target ?? "");
    private static string E(string? s) => WebUtility.HtmlEncode(s ?? "");

    public static string BuildHtml(string labelA, IReadOnlyList<Finding> a, string labelB, IReadOnlyList<Finding> b)
    {
        var setA = a.GroupBy(Key).ToDictionary(g => g.Key, g => g.First());
        var setB = b.GroupBy(Key).ToDictionary(g => g.Key, g => g.First());
        var added = setB.Where(kv => !setA.ContainsKey(kv.Key)).Select(kv => kv.Value).ToList();
        var removed = setA.Where(kv => !setB.ContainsKey(kv.Key)).Select(kv => kv.Value).ToList();
        var common = setB.Where(kv => setA.ContainsKey(kv.Key)).Select(kv => kv.Value).ToList();

        var sb = new StringBuilder();
        sb.Append("<!doctype html><html><head><meta charset='utf-8'><title>Scan Diff</title><style>");
        sb.Append("body{font-family:Segoe UI,Arial;background:#0F1420;color:#F1F5FB;margin:24px}");
        sb.Append("h1{color:#E74C3C}h2{border-bottom:1px solid #2A3550;padding-bottom:6px;margin-top:28px}");
        sb.Append("table{border-collapse:collapse;width:100%;margin-top:8px}");
        sb.Append("td,th{border:1px solid #2A3550;padding:6px 10px;text-align:left;font-size:13px}");
        sb.Append("th{background:#1A2233}.add{color:#2ECC71}.rem{color:#E74C3C}.sev{font-weight:bold}");
        sb.Append(".muted{color:#8A98B0}</style></head><body>");
        sb.Append($"<h1>Scan Diff</h1><p class='muted'>A = {E(labelA)} &nbsp;→&nbsp; B = {E(labelB)}</p>");
        sb.Append($"<p><span class='add'>+{added.Count} new</span> &nbsp; <span class='rem'>-{removed.Count} resolved/gone</span> &nbsp; <span class='muted'>{common.Count} unchanged</span></p>");

        Section(sb, "New in B (appeared)", added, "add");
        Section(sb, "Only in A (no longer present)", removed, "rem");
        Section(sb, "Unchanged (in both)", common, "muted");

        sb.Append("</body></html>");
        return sb.ToString();
    }

    private static void Section(StringBuilder sb, string title, List<Finding> items, string cls)
    {
        sb.Append($"<h2>{title} ({items.Count})</h2>");
        if (items.Count == 0) { sb.Append("<p class='muted'>none</p>"); return; }
        sb.Append("<table><tr><th>Severity</th><th>Title</th><th>Target</th><th>Category</th><th>Source</th></tr>");
        foreach (var f in items.OrderByDescending(x => x.Severity))
            sb.Append($"<tr><td class='sev {cls}'>{f.Severity}</td><td>{E(f.Title)}</td><td>{E(f.Target)}</td><td>{E(f.Category)}</td><td>{E(f.Source)}</td></tr>");
        sb.Append("</table>");
    }
}
