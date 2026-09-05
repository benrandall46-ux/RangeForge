using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using RangeForge.Core.Models;

namespace RangeForge.App.Services;

/// <summary>
/// Builds a Maltego-style entity graph from OSINT findings. Entities (domains, IPs, ASNs,
/// emails, netblocks, CVEs, URLs) are extracted generically by pattern from each finding's
/// Target/Title/Description and linked to that finding's subject, then rendered as an
/// interactive vis-network page (opened in the browser). Also exports entities for Maltego CE.
/// </summary>
public static class OsintGraph
{
    private sealed record Node(string Id, string Label, string Group);

    private static readonly Regex ReCidr = new(@"\b(\d{1,3}(?:\.\d{1,3}){3})/\d{1,2}\b", RegexOptions.Compiled);
    private static readonly Regex ReIp = new(@"\b\d{1,3}(?:\.\d{1,3}){3}\b", RegexOptions.Compiled);
    private static readonly Regex ReEmail = new(@"\b[\w.+-]+@[A-Za-z0-9-]+\.[A-Za-z0-9.-]+\b", RegexOptions.Compiled);
    private static readonly Regex ReAsn = new(@"\bAS\d{2,7}\b", RegexOptions.Compiled);
    private static readonly Regex ReCve = new(@"\bCVE-\d{4}-\d{3,7}\b", RegexOptions.Compiled);
    private static readonly Regex ReUrl = new(@"https?://[^\s""'<>]+", RegexOptions.Compiled);
    private static readonly Regex ReDomain = new(@"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    /// <summary>OSINT data-source / provider hosts that should not appear as target entities.</summary>
    private static readonly HashSet<string> SourceHosts = new(System.StringComparer.OrdinalIgnoreCase)
    {
        "crt.sh", "ipwho.is", "shodan.io", "internetdb.shodan.io", "stat.ripe.net", "dns.google",
        "web.archive.org", "api.xposedornot.com", "xposedornot.com", "blockchain.info", "blockchair.com",
        "api.blockchair.com", "apilayer.net", "nvd.nist.gov", "google.com", "www.google.com", "bing.com",
        "www.bing.com", "duckduckgo.com", "rdap.org", "iana-servers.net"
    };

    private static bool IsNoise(string v) =>
        SourceHosts.Contains(v) || SourceHosts.Any(h => v.EndsWith("." + h, System.StringComparison.OrdinalIgnoreCase));

    private static string Classify(string v)
    {
        if (ReCve.IsMatch(v)) return "cve";
        if (v.StartsWith("AS") && ReAsn.IsMatch(v)) return "asn";
        if (ReCidr.IsMatch(v)) return "netblock";
        if (ReUrl.IsMatch(v)) return "url";
        if (ReEmail.IsMatch(v)) return "email";
        if (Regex.IsMatch(v, @"^\d{1,3}(\.\d{1,3}){3}$")) return "ip";
        if (ReDomain.IsMatch(v)) return "domain";
        return "other";
    }

    /// <summary>Extract typed entity values from a text blob, in priority order (no overlaps).</summary>
    private static IEnumerable<string> Extract(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) yield break;
        var claimed = new List<(int, int)>();
        bool Free(Match m) { foreach (var (s, e) in claimed) if (m.Index < e && m.Index + m.Length > s) return false; claimed.Add((m.Index, m.Index + m.Length)); return true; }
        foreach (Match m in ReUrl.Matches(text)) if (Free(m)) yield return m.Value.TrimEnd('.', ',', ')');
        foreach (Match m in ReEmail.Matches(text)) if (Free(m)) yield return m.Value;
        foreach (Match m in ReCve.Matches(text)) if (Free(m)) yield return m.Value;
        foreach (Match m in ReAsn.Matches(text)) if (Free(m)) yield return m.Value;
        foreach (Match m in ReCidr.Matches(text)) if (Free(m)) yield return m.Value;
        foreach (Match m in ReIp.Matches(text)) if (Free(m)) yield return m.Value;
        foreach (Match m in ReDomain.Matches(text)) if (Free(m)) yield return m.Value.ToLowerInvariant().TrimEnd('.');
    }

    public static (int Nodes, int Edges, string Html) Build(IEnumerable<Finding> findings, string title, int maxNodes = 1200)
    {
        var nodes = new Dictionary<string, Node>();
        var edges = new HashSet<(string, string)>();

        Node Ensure(string value)
        {
            var key = value.ToLowerInvariant();
            if (!nodes.TryGetValue(key, out var n))
            {
                n = new Node("n" + nodes.Count, value, Classify(value));
                nodes[key] = n;
            }
            return n;
        }

        foreach (var f in findings)
        {
            if (nodes.Count > maxNodes) break;
            // subject node = the finding's Target (fall back to first entity in the title)
            var subjectVal = !string.IsNullOrWhiteSpace(f.Target) ? f.Target!.Trim()
                             : Extract(f.Title).FirstOrDefault();
            if (string.IsNullOrWhiteSpace(subjectVal)) continue;
            var subject = Ensure(subjectVal);

            foreach (var ent in Extract(f.Title).Concat(Extract(f.Description)))
            {
                if (nodes.Count > maxNodes) break;
                if (string.Equals(ent, subjectVal, System.StringComparison.OrdinalIgnoreCase)) continue;
                if (IsNoise(ent)) continue;
                var node = Ensure(ent);
                edges.Add((subject.Id, node.Id));
            }
        }

        var nodeJson = JsonSerializer.Serialize(nodes.Values.Select(n => new { id = n.Id, label = n.Label, group = n.Group }));
        var edgeJson = JsonSerializer.Serialize(edges.Select(e => new { from = e.Item1, to = e.Item2 }));
        return (nodes.Count, edges.Count, Html(title, nodeJson, edgeJson, nodes.Count, edges.Count));
    }

    /// <summary>Maltego CE import: one entity per row (EntityType,Value). Import via Maltego's table/CSV import.</summary>
    public static string ToMaltegoCsv(IEnumerable<Finding> findings)
    {
        var seen = new HashSet<string>(System.StringComparer.OrdinalIgnoreCase);
        var sb = new StringBuilder("MaltegoEntity,Value\n");
        foreach (var f in findings)
            foreach (var v in Extract(f.Target).Concat(Extract(f.Title)).Concat(Extract(f.Description)))
            {
                if (IsNoise(v) || !seen.Add(v)) continue;
                var t = Classify(v) switch
                {
                    "domain" => "maltego.Domain", "ip" => "maltego.IPv4Address", "email" => "maltego.EmailAddress",
                    "asn" => "maltego.AS", "netblock" => "maltego.Netblock", "url" => "maltego.URL",
                    "cve" => "maltego.Vulnerability", _ => "maltego.Phrase"
                };
                sb.Append(t).Append(',').Append('"').Append(v.Replace("\"", "\"\"")).Append('"').Append('\n');
            }
        return sb.ToString();
    }

    private static string Html(string title, string nodeJson, string edgeJson, int n, int e)
    {
        // Opened as a local file in the user's real browser, so a CDN is fine here.
        return $@"<!doctype html><html><head><meta charset='utf-8'><title>{WebUtility.HtmlEncode(title)}</title>
<script src='https://cdnjs.cloudflare.com/ajax/libs/vis-network/9.1.6/standalone/umd/vis-network.min.js'></script>
<style>
 body{{margin:0;font:13px 'Segoe UI',Arial,sans-serif;background:#0f1622;color:#e8edf4}}
 #bar{{padding:8px 14px;background:#16202e;border-bottom:1px solid #26303f}}
 #bar b{{color:#fff}} .lg{{display:inline-block;margin-left:14px}}
 .dot{{display:inline-block;width:11px;height:11px;border-radius:50%;margin-right:4px;vertical-align:middle}}
 #net{{width:100vw;height:calc(100vh - 38px)}}
</style></head><body>
<div id='bar'><b>{WebUtility.HtmlEncode(title)}</b> — {n} entities, {e} links
 <span class='lg'><span class='dot' style='background:#4d7fd6'></span>domain</span>
 <span class='lg'><span class='dot' style='background:#3fae6b'></span>ip</span>
 <span class='lg'><span class='dot' style='background:#d98b34'></span>asn</span>
 <span class='lg'><span class='dot' style='background:#9b6dd6'></span>email</span>
 <span class='lg'><span class='dot' style='background:#2fa7a0'></span>netblock</span>
 <span class='lg'><span class='dot' style='background:#c0392b'></span>cve</span>
 <span class='lg'><span class='dot' style='background:#8a97a8'></span>url/other</span>
</div>
<div id='net'></div>
<script>
 var nodes=new vis.DataSet({nodeJson});
 var edges=new vis.DataSet({edgeJson});
 var groups={{
   domain:{{color:{{background:'#4d7fd6',border:'#2b527f'}}}}, ip:{{color:{{background:'#3fae6b',border:'#26744a'}}}},
   asn:{{color:{{background:'#d98b34',border:'#9c6321'}}}}, email:{{color:{{background:'#9b6dd6',border:'#6a48a0'}}}},
   netblock:{{color:{{background:'#2fa7a0',border:'#1f716c'}}}}, cve:{{color:{{background:'#c0392b',border:'#8a2820'}}}},
   url:{{color:{{background:'#8a97a8',border:'#5c6675'}}}}, other:{{color:{{background:'#8a97a8',border:'#5c6675'}}}}
 }};
 new vis.Network(document.getElementById('net'), {{nodes:nodes,edges:edges}}, {{
   groups:groups, nodes:{{shape:'dot',size:12,font:{{color:'#e8edf4',size:12}}}},
   edges:{{color:{{color:'#3a4658'}},smooth:false}},
   physics:{{stabilization:true,barnesHut:{{gravitationalConstant:-8000,springLength:120}}}},
   interaction:{{hover:true,tooltipDelay:120}}
 }});
</script></body></html>";
    }
}
