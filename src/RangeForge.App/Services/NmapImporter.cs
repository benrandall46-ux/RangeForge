using System.Collections.Generic;
using System.Linq;
using System.Xml.Linq;
using RangeForge.Core.Models;

namespace RangeForge.App.Services;

/// <summary>Parses nmap -oX and masscan -oX XML into normalized findings (one per open port).</summary>
public static class NmapImporter
{
    public sealed class Result
    {
        public List<string> Hosts { get; } = new();
        public List<Finding> Findings { get; } = new();
    }

    public static Result Parse(string xml)
    {
        var res = new Result();
        var doc = XDocument.Parse(xml);
        foreach (var host in doc.Descendants("host"))
        {
            // prefer ipv4/ipv6 address; fall back to first address element
            var addr = host.Elements("address")
                           .FirstOrDefault(a => (string?)a.Attribute("addrtype") is "ipv4" or "ipv6")
                       ?? host.Elements("address").FirstOrDefault();
            var ip = (string?)addr?.Attribute("addr");
            if (string.IsNullOrWhiteSpace(ip)) continue;
            var hostname = host.Descendants("hostname").Select(h => (string?)h.Attribute("name")).FirstOrDefault();
            if (!res.Hosts.Contains(ip)) res.Hosts.Add(ip);

            foreach (var port in host.Descendants("port"))
            {
                var state = (string?)port.Element("state")?.Attribute("state");
                if (!string.Equals(state, "open", System.StringComparison.OrdinalIgnoreCase)) continue;
                var proto = (string?)port.Attribute("protocol") ?? "tcp";
                var portid = (string?)port.Attribute("portid") ?? "?";
                var svc = port.Element("service");
                var svcName = (string?)svc?.Attribute("name") ?? "";
                var product = (string?)svc?.Attribute("product");
                var version = (string?)svc?.Attribute("version");
                var extra = (string?)svc?.Attribute("extrainfo");
                var banner = string.Join(" ", new[] { product, version, extra }.Where(s => !string.IsNullOrWhiteSpace(s)));

                var title = $"Open {proto}/{portid} {svcName}".Trim();
                var desc = $"Host: {ip}" + (hostname is null ? "" : $" ({hostname})") +
                           $"\nPort: {portid}/{proto}\nService: {svcName}" +
                           (banner.Length > 0 ? $"\nBanner: {banner}" : "");
                res.Findings.Add(new Finding
                {
                    Title = title,
                    Severity = Severity.Info,
                    Category = "Open Port",
                    Target = ip,
                    Source = "nmap",
                    Description = desc
                });
            }
        }
        return res;
    }
}
