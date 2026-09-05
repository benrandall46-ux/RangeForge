using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// Cryptocurrency address intelligence via free public block explorers (no key): balance,
/// transaction count and totals for a Bitcoin or Ethereum address. Passive OSINT.
/// </summary>
public sealed class CryptoAddressTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "crypto-address",
        Name = "Crypto Address Lookup (OSINT)",
        Category = ToolCategory.Osint,
        Description = "Balance / tx history for a Bitcoin or Ethereum address (public explorers, no key).",
        Runner = "builtin",
        DefaultExecutor = ExecutorKind.Local,
        Tags = new[] { "osint", "crypto", "bitcoin", "ethereum", "blockchain", "passive" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "address", Label = "BTC or ETH address", Type = ParameterType.Text, Required = true },
    };

    private static readonly Regex Btc = new(@"^(bc1[a-z0-9]{20,}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$", RegexOptions.Compiled);
    private static readonly Regex Eth = new(@"^0x[0-9a-fA-F]{40}$", RegexOptions.Compiled);

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var addr = (ctx.Get("address") ?? "").Trim();
        if (addr.Length == 0) { run.Error = "Provide a crypto address."; return run; }

        using var http = OsintHttp.New();
        string desc; string chain;
        if (Btc.IsMatch(addr))
        {
            chain = "Bitcoin";
            output.Report($"[crypto] BTC {addr} …");
            desc = ParseBtc(await OsintHttp.GetJson(http, $"https://blockchain.info/rawaddr/{addr}?limit=0", ct));
        }
        else if (Eth.IsMatch(addr))
        {
            chain = "Ethereum";
            output.Report($"[crypto] ETH {addr} …");
            desc = ParseEth(await OsintHttp.GetJson(http, $"https://api.blockchair.com/ethereum/dashboards/address/{addr.ToLowerInvariant()}", ct));
        }
        else { run.Error = "Address is neither a recognized Bitcoin nor Ethereum address."; return run; }

        if (desc.Length == 0) { output.Report("[crypto] no data (explorer unavailable or address unused)."); desc = "No data returned."; }
        run.Findings.Add(new Finding
        {
            Title = $"{chain} address: {addr}",
            Severity = Severity.Info, Category = "OSINT", Source = "blockexplorer", Target = addr, Description = desc
        });
        output.Report("[crypto] done.");
        return run;
    }

    public static string ParseBtc(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return "";
        try
        {
            using var doc = JsonDocument.Parse(json);
            var r = doc.RootElement;
            long Sat(string k) => r.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetInt64() : 0;
            long nTx = r.TryGetProperty("n_tx", out var n) && n.ValueKind == JsonValueKind.Number ? n.GetInt64() : 0;
            return $"Chain: Bitcoin\nBalance: {Btcf(Sat("final_balance"))} BTC\n" +
                   $"Transactions: {nTx}\nTotal received: {Btcf(Sat("total_received"))} BTC\n" +
                   $"Total sent: {Btcf(Sat("total_sent"))} BTC";
        }
        catch { return ""; }
    }

    public static string ParseEth(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return "";
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Object) return "";
            foreach (var prop in data.EnumerateObject())
            {
                if (!prop.Value.TryGetProperty("address", out var a)) continue;
                string balWei = a.TryGetProperty("balance", out var b) ? (b.ValueKind == JsonValueKind.String ? b.GetString() ?? "0" : b.GetRawText()) : "0";
                var eth = WeiToEth(balWei);
                long txc = a.TryGetProperty("transaction_count", out var t) && t.ValueKind == JsonValueKind.Number ? t.GetInt64() : 0;
                double? usd = a.TryGetProperty("balance_usd", out var u) && u.ValueKind == JsonValueKind.Number ? u.GetDouble() : null;
                return $"Chain: Ethereum\nBalance: {eth} ETH" + (usd is not null ? $"  (~${usd:N2})" : "") + $"\nTransactions: {txc}";
            }
            return "";
        }
        catch { return ""; }
    }

    private static string Btcf(long satoshis) => (satoshis / 100_000_000m).ToString("0.########", CultureInfo.InvariantCulture);

    private static string WeiToEth(string wei)
    {
        if (!System.Numerics.BigInteger.TryParse(wei, out var w)) return "0";
        var eth = (decimal)w / 1_000_000_000_000_000_000m;
        return eth.ToString("0.########", CultureInfo.InvariantCulture);
    }
}
