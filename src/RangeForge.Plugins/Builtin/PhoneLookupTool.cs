using System.Text.Json;
using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// Phone-number OSINT: derives the country from the international dialing code locally (no key),
/// and — if a free numverify key is supplied — enriches with carrier, line type and validity.
/// Passive OSINT.
/// </summary>
public sealed class PhoneLookupTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "phone-lookup",
        Name = "Phone Number Lookup (OSINT)",
        Category = ToolCategory.Osint,
        Description = "Country from dialing code (no key); carrier/line type with an optional numverify key.",
        Runner = "builtin",
        DefaultExecutor = ExecutorKind.Local,
        Tags = new[] { "osint", "phone", "numverify", "passive" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "phone", Label = "Phone (E.164, e.g. +14155552671)", Type = ParameterType.Text, Required = true },
        new() { Key = "numverifyKey", Label = "numverify API key (optional)", Type = ParameterType.Text, Default = "",
                Help = "Free key from numverify.com enriches with carrier & line type. Leave blank for country-only." },
    };

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var raw = (ctx.Get("phone") ?? "").Trim();
        var digits = new string(raw.Where(char.IsDigit).ToArray());
        if (digits.Length < 6) { run.Error = "Provide a phone number in international format (e.g. +14155552671)."; return run; }

        var (code, country) = GuessCountry(digits);
        var desc = $"Number: {raw}\nDialing code: +{code}\nCountry (from code): {country ?? "unknown"}";

        var key = (ctx.Get("numverifyKey") ?? "").Trim();
        if (key.Length > 0)
        {
            output.Report("[phone] numverify enrichment …");
            using var http = OsintHttp.New();
            var nv = ParseNumverify(await OsintHttp.GetJson(http, $"http://apilayer.net/api/validate?access_key={key}&number={Uri.EscapeDataString(raw)}", ct));
            if (nv is not null)
                desc += $"\nValid: {nv.Valid}\nCountry: {nv.Country}\nLocation: {nv.Location}\nCarrier: {nv.Carrier}\nLine type: {nv.LineType}";
            else output.Report("[phone] numverify returned no data (bad key or quota).");
        }
        else output.Report("[phone] country-only (no numverify key set).");

        run.Findings.Add(new Finding
        {
            Title = $"Phone: {raw}" + (country is not null ? $" [{country}]" : ""),
            Severity = Severity.Info, Category = "OSINT", Source = "phone", Target = raw, Description = desc
        });
        return run;
    }

    public sealed record NumverifyResult(bool Valid, string? Country, string? Location, string? Carrier, string? LineType);

    public static NumverifyResult? ParseNumverify(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var r = doc.RootElement;
            if (r.TryGetProperty("success", out var s) && s.ValueKind == JsonValueKind.False) return null;
            if (!r.TryGetProperty("valid", out _)) return null;
            string? S(string k) => r.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            bool valid = r.TryGetProperty("valid", out var vv) && vv.ValueKind == JsonValueKind.True;
            return new NumverifyResult(valid, S("country_name"), S("location"), S("carrier"), S("line_type"));
        }
        catch { return null; }
    }

    /// <summary>Longest-prefix match of the international dialing code against a common-code table.</summary>
    public static (string Code, string? Country) GuessCountry(string digits)
    {
        for (int len = 4; len >= 1; len--)
        {
            if (digits.Length < len) continue;
            var pre = digits[..len];
            if (Codes.TryGetValue(pre, out var country)) return (pre, country);
        }
        return (digits[..Math.Min(3, digits.Length)], null);
    }

    // Common international dialing codes (not exhaustive; enrich with numverify for full detail).
    private static readonly Dictionary<string, string> Codes = new()
    {
        ["1"] = "US/Canada (NANP)", ["7"] = "Russia/Kazakhstan",
        ["20"] = "Egypt", ["27"] = "South Africa", ["30"] = "Greece", ["31"] = "Netherlands",
        ["32"] = "Belgium", ["33"] = "France", ["34"] = "Spain", ["36"] = "Hungary",
        ["39"] = "Italy", ["40"] = "Romania", ["41"] = "Switzerland", ["43"] = "Austria",
        ["44"] = "United Kingdom", ["45"] = "Denmark", ["46"] = "Sweden", ["47"] = "Norway",
        ["48"] = "Poland", ["49"] = "Germany", ["51"] = "Peru", ["52"] = "Mexico",
        ["53"] = "Cuba", ["54"] = "Argentina", ["55"] = "Brazil", ["56"] = "Chile",
        ["57"] = "Colombia", ["58"] = "Venezuela", ["60"] = "Malaysia", ["61"] = "Australia",
        ["62"] = "Indonesia", ["63"] = "Philippines", ["64"] = "New Zealand", ["65"] = "Singapore",
        ["66"] = "Thailand", ["81"] = "Japan", ["82"] = "South Korea", ["84"] = "Vietnam",
        ["86"] = "China", ["90"] = "Turkey", ["91"] = "India", ["92"] = "Pakistan",
        ["93"] = "Afghanistan", ["94"] = "Sri Lanka", ["95"] = "Myanmar", ["98"] = "Iran",
        ["212"] = "Morocco", ["213"] = "Algeria", ["216"] = "Tunisia", ["218"] = "Libya",
        ["234"] = "Nigeria", ["254"] = "Kenya", ["255"] = "Tanzania", ["256"] = "Uganda",
        ["351"] = "Portugal", ["352"] = "Luxembourg", ["353"] = "Ireland", ["354"] = "Iceland",
        ["358"] = "Finland", ["359"] = "Bulgaria", ["370"] = "Lithuania", ["371"] = "Latvia",
        ["372"] = "Estonia", ["380"] = "Ukraine", ["381"] = "Serbia", ["385"] = "Croatia",
        ["386"] = "Slovenia", ["420"] = "Czechia", ["421"] = "Slovakia", ["852"] = "Hong Kong",
        ["880"] = "Bangladesh", ["886"] = "Taiwan", ["961"] = "Lebanon", ["962"] = "Jordan",
        ["963"] = "Syria", ["964"] = "Iraq", ["965"] = "Kuwait", ["966"] = "Saudi Arabia",
        ["967"] = "Yemen", ["968"] = "Oman", ["971"] = "UAE", ["972"] = "Israel",
        ["973"] = "Bahrain", ["974"] = "Qatar", ["977"] = "Nepal", ["992"] = "Tajikistan",
        ["994"] = "Azerbaijan", ["995"] = "Georgia", ["998"] = "Uzbekistan",
    };
}
