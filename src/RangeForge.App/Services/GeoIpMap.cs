using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using RangeForge.Core.Models;

namespace RangeForge.App.Services;

/// <summary>
/// Plots geolocated OSINT findings on an interactive Leaflet world map. Reads the "(lat, lon)"
/// coordinates embedded by the IP Intelligence / GeoIP Batch tools. Opened in the browser.
/// </summary>
public static class GeoIpMap
{
    private static readonly Regex ReCoord = new(@"\(\s*(-?\d{1,3}(?:\.\d+)?)\s*,\s*(-?\d{1,3}(?:\.\d+)?)\s*\)", RegexOptions.Compiled);

    private sealed record Marker(double Lat, double Lon, string Label, string Info);

    public static (int Count, string Html) Build(IEnumerable<Finding> findings, string title)
    {
        var markers = new List<Marker>();
        foreach (var f in findings)
        {
            var text = (f.Description ?? "") + "\n" + (f.Title ?? "");
            var m = ReCoord.Match(text);
            if (!m.Success) continue;
            if (!double.TryParse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture, out var lat)) continue;
            if (!double.TryParse(m.Groups[2].Value, System.Globalization.CultureInfo.InvariantCulture, out var lon)) continue;
            if (lat == 0 && lon == 0) continue;
            var info = (f.Description ?? "").Replace("\r", "").Replace("\n", " · ");
            markers.Add(new Marker(lat, lon, f.Title ?? f.Target ?? "", info));
        }

        var json = JsonSerializer.Serialize(markers.Select(m => new { lat = m.Lat, lon = m.Lon, label = m.Label, info = m.Info }));
        return (markers.Count, Html(title, json, markers.Count));
    }

    private static string Html(string title, string markerJson, int n)
    {
        return $@"<!doctype html><html><head><meta charset='utf-8'><title>{WebUtility.HtmlEncode(title)}</title>
<link rel='stylesheet' href='https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.9.4/leaflet.min.css'/>
<script src='https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.9.4/leaflet.min.js'></script>
<style>body{{margin:0;font:13px 'Segoe UI',Arial,sans-serif}} #bar{{padding:6px 12px;background:#16202e;color:#e8edf4}} #map{{width:100vw;height:calc(100vh - 30px)}}</style>
</head><body>
<div id='bar'><b>{WebUtility.HtmlEncode(title)}</b> — {n} located host(s)</div>
<div id='map'></div>
<script>
 var pts={markerJson};
 var map=L.map('map').setView([20,0],2);
 L.tileLayer('https://{{s}}.tile.openstreetmap.org/{{z}}/{{x}}/{{y}}.png',{{maxZoom:18,attribution:'© OpenStreetMap'}}).addTo(map);
 var group=[];
 pts.forEach(function(p){{
   var mk=L.marker([p.lat,p.lon]).addTo(map).bindPopup('<b>'+p.label+'</b><br>'+p.info);
   group.push(mk);
 }});
 if(group.length){{var fg=L.featureGroup(group);map.fitBounds(fg.getBounds().pad(0.3));}}
</script></body></html>";
    }
}
