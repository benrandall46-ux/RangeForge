using System.Text;

namespace RangeForge.App.Services;

/// <summary>
/// Analyzes a set of collected tokens (session cookies, CSRF tokens, …) for randomness:
/// Shannon entropy per character and per position, character-set size, uniqueness, and a
/// conservative estimate of effective entropy bits with a verdict. Approximates Burp's
/// Sequencer (character/position level rather than full FIPS bit-level tests).
/// </summary>
public static class SequencerAnalyzer
{
    public sealed record Result(string Report, double EstimatedBits, int Count);

    public static Result Analyze(IReadOnlyList<string> tokens)
    {
        if (tokens.Count == 0) return new("No tokens collected.", 0, 0);

        int n = tokens.Count;
        int unique = tokens.Distinct().Count();
        var lens = tokens.Select(t => t.Length).ToList();
        int minLen = lens.Min(), maxLen = lens.Max();
        int modeLen = lens.GroupBy(x => x).OrderByDescending(g => g.Count()).First().Key;
        double avgLen = lens.Average();

        var allChars = string.Concat(tokens);
        var charset = allChars.Distinct().OrderBy(c => c).ToArray();
        double perChar = ShannonEntropy(allChars);          // bits per character

        // per-position entropy over the uniform-length subset (more accurate for structured tokens)
        var uniform = tokens.Where(t => t.Length == modeLen).ToList();
        double perPosTotal = 0;
        var perPos = new List<double>();
        if (uniform.Count >= 2)
            for (int p = 0; p < modeLen; p++)
            {
                var h = ShannonEntropy(uniform.Select(t => t[p]));
                perPos.Add(h);
                perPosTotal += h;
            }

        bool usePos = uniform.Count >= n * 0.8 && perPosTotal > 0;
        double estBits = usePos ? perPosTotal : perChar * avgLen;

        string verdict = estBits switch
        {
            < 32 => "VERY WEAK — token looks predictable / low entropy",
            < 64 => "WEAK — below modern session-token strength (aim ≥ 128 bits)",
            < 96 => "MODERATE",
            < 128 => "GOOD",
            _ => "STRONG (≥128 bits effective entropy)"
        };

        var sb = new StringBuilder();
        sb.AppendLine("=== RangeForge Sequencer ===");
        sb.AppendLine($"Samples collected : {n}");
        sb.AppendLine($"Unique tokens     : {unique}  ({(n - unique)} duplicate(s))");
        if (unique < n) sb.AppendLine("  ⚠ duplicates found — a strong token generator should not repeat.");
        sb.AppendLine($"Length            : min {minLen}, max {maxLen}, mode {modeLen}, avg {avgLen:F1}");
        if (minLen != maxLen) sb.AppendLine("  note: variable length — per-position analysis uses the modal length subset.");
        sb.AppendLine($"Character set     : {charset.Length} distinct chars");
        sb.AppendLine($"  {new string(charset.Where(c => !char.IsControl(c)).ToArray())}");
        sb.AppendLine();
        sb.AppendLine($"Shannon entropy   : {perChar:F3} bits/char  (max {Math.Log2(Math.Max(1, charset.Length)):F3} for this charset)");
        if (usePos)
            sb.AppendLine($"Per-position sum  : {perPosTotal:F1} bits over {modeLen} positions ({uniform.Count} uniform-length samples)");
        sb.AppendLine();
        sb.AppendLine($"Estimated effective entropy: ~{estBits:F0} bits");
        sb.AppendLine($"VERDICT: {verdict}");

        if (usePos && perPos.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("Per-position entropy (bits):");
            for (int i = 0; i < perPos.Count; i++)
                sb.Append($" p{i:00}={perPos[i]:F2}" + ((i + 1) % 8 == 0 ? "\n" : ""));
            sb.AppendLine();
        }
        return new(sb.ToString(), estBits, n);
    }

    private static double ShannonEntropy(IEnumerable<char> chars)
    {
        var counts = new Dictionary<char, int>();
        int total = 0;
        foreach (var c in chars) { counts[c] = counts.GetValueOrDefault(c) + 1; total++; }
        if (total == 0) return 0;
        double h = 0;
        foreach (var kv in counts) { double p = (double)kv.Value / total; h -= p * Math.Log2(p); }
        return h;
    }
}
