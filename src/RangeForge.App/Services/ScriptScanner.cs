using System.Text.RegularExpressions;

namespace RangeForge.App.Services;

/// <summary>
/// Heuristically scans a script for the variables a user would want to fill in from
/// the UI: argparse options, sys.argv positionals, and input() prompts. Returns
/// suggested parameters + an arg template / stdin-prompt list. Best-effort — the user
/// reviews and tweaks the result before saving.
/// </summary>
public static class ScriptScanner
{
    public sealed class Detected
    {
        public string Key = "";
        public string Label = "";
        public string Type = "Text";
        public bool Required;
        public string Default = "";
        public bool IsStdin;      // came from an input() prompt
    }

    public sealed class Result
    {
        public List<Detected> Parameters = new();
        public List<string> ArgTemplate = new();
        public List<string> StdinPrompts = new();
        public List<string> Notes = new();
    }

    public static Result Scan(string code)
    {
        var r = new Result();
        if (string.IsNullOrWhiteSpace(code)) { r.Notes.Add("Script is empty."); return r; }

        bool hasArgparse = code.Contains("add_argument");
        if (hasArgparse) ScanArgparse(code, r);

        // input() prompts -> stdin params (in source order)
        ScanInputs(code, r);

        // sys.argv positionals only when argparse isn't doing the parsing
        if (!hasArgparse) ScanArgv(code, r);

        // hardcoded module-level literals (e.g. ip = "10.10.1.1", interface = "eth0")
        ScanTopLevelVars(code, r);

        if (r.Parameters.Count == 0)
            r.Notes.Add("No argparse args, input() prompts, or sys.argv[] usage found. Add parameters manually.");
        else
            r.Notes.Add($"Detected {r.Parameters.Count} parameter(s). Review types/required, then Save.");
        return r;
    }

    // --- argparse: add_argument("-t","--target", type=int, required=True, default=..) ---
    private static readonly Regex AddArg = new(
        @"add_argument\(\s*(?<opts>(?:['""][^'""]+['""]\s*,?\s*)+)(?<rest>[^)]*)\)",
        RegexOptions.Compiled);

    private static void ScanArgparse(string code, Result r)
    {
        foreach (Match m in AddArg.Matches(code))
        {
            var optStrings = Regex.Matches(m.Groups["opts"].Value, @"['""](?<v>[^'""]+)['""]")
                                  .Select(x => x.Groups["v"].Value).ToList();
            if (optStrings.Count == 0) continue;

            // prefer the long option (--foo); else short (-f); else positional
            string? longOpt = optStrings.FirstOrDefault(o => o.StartsWith("--"));
            string? shortOpt = optStrings.FirstOrDefault(o => o.StartsWith("-") && !o.StartsWith("--"));
            string chosen = longOpt ?? shortOpt ?? optStrings[0];
            bool positional = !chosen.StartsWith("-");
            string key = chosen.TrimStart('-');
            if (string.IsNullOrWhiteSpace(key)) continue;

            var rest = m.Groups["rest"].Value;
            string type = "Text";
            if (Regex.IsMatch(rest, @"type\s*=\s*int")) type = "Number";
            else if (Regex.IsMatch(rest, @"type\s*=\s*float")) type = "Number";
            if (Regex.IsMatch(rest, @"action\s*=\s*['""]store_true['""]")) type = "Bool";

            bool required = Regex.IsMatch(rest, @"required\s*=\s*True");
            var defM = Regex.Match(rest, @"default\s*=\s*(?<d>[^,)\r\n]+)");
            string def = defM.Success ? defM.Groups["d"].Value.Trim().Trim('\'', '"') : "";
            // a target-ish name gets the Target type so the scope guard applies
            if (Regex.IsMatch(key, @"target|host|ip|url|rhost", RegexOptions.IgnoreCase)) type = "Target";

            if (r.Parameters.Any(p => p.Key == key)) continue;
            r.Parameters.Add(new Detected { Key = key, Label = key, Type = type, Required = required, Default = def });

            // build arg template token
            var optForCli = longOpt ?? shortOpt;
            if (positional || optForCli is null) r.ArgTemplate.Add($"{{{{{key}}}}}");
            else if (type == "Bool") r.ArgTemplate.Add(optForCli);   // flag; presence toggled elsewhere
            else { r.ArgTemplate.Add(optForCli); r.ArgTemplate.Add($"{{{{{key}}}}}"); }
        }
    }

    // --- input("Prompt: ") -> stdin params, in order ---
    private static readonly Regex InputCall = new(
        @"input\(\s*(?<q>(?:f?['""][^'""]*['""])?)\s*\)", RegexOptions.Compiled);

    private static readonly HashSet<string> Stop = new(StringComparer.OrdinalIgnoreCase)
    { "enter","please","the","to","be","a","an","of","file","location","path","your","input","for","and","here","name" };

    private static void ScanInputs(string code, Result r)
    {
        int idx = 0;
        foreach (Match m in InputCall.Matches(code))
        {
            idx++;
            var prompt = m.Groups["q"].Value.Trim().TrimStart('f').Trim('\'', '"');
            var key = KeyFromPrompt(prompt, idx, r);
            if (r.Parameters.Any(p => p.Key == key)) continue;

            var d = new Detected
            {
                Key = key,
                Label = string.IsNullOrWhiteSpace(prompt) ? key : prompt.TrimEnd(':', ' '),
                Type = Regex.IsMatch(key, @"target|host|ip|url", RegexOptions.IgnoreCase) ? "Target"
                     : Regex.IsMatch(prompt, @"password|hash", RegexOptions.IgnoreCase) ? "Text"
                     : Regex.IsMatch(prompt, @"file|location|path|wordlist", RegexOptions.IgnoreCase) ? "FilePath"
                     : "Text",
                IsStdin = true
            };
            r.Parameters.Add(d);
            r.StdinPrompts.Add(key);
        }
    }

    private static string KeyFromPrompt(string prompt, int idx, Result r)
    {
        var words = Regex.Matches(prompt.ToLowerInvariant(), @"[a-z]+").Select(x => x.Value)
                         .Where(w => !Stop.Contains(w)).ToList();
        string key = words.FirstOrDefault() ?? $"value{idx}";
        // ensure uniqueness
        var baseKey = key; int n = 1;
        while (r.Parameters.Any(p => p.Key == key)) key = $"{baseKey}{++n}";
        return key;
    }

    // --- hardcoded module-level literals: name = "..." / name = 123 (column 0) ---
    private static readonly Regex TopVar = new(
        @"^(?<name>[A-Za-z_]\w*)\s*=\s*(?<val>'[^']*'|""[^""]*""|\d+(?:\.\d+)?)\s*(?:#.*)?$",
        RegexOptions.Compiled | RegexOptions.Multiline);

    private static readonly HashSet<string> VarNoise = new(StringComparer.OrdinalIgnoreCase)
    { "result","response","code","count","i","n","x","s","r","sock","data","line","word","banner","ascii_banner" };

    private static void ScanTopLevelVars(string code, Result r)
    {
        int found = 0;
        foreach (Match m in TopVar.Matches(code))
        {
            var name = m.Groups["name"].Value;
            if (name.StartsWith('_') || VarNoise.Contains(name)) continue;
            if (r.Parameters.Any(p => p.Key == name)) continue;

            var raw = m.Groups["val"].Value.Trim();
            bool numeric = !raw.StartsWith('\'') && !raw.StartsWith('"');
            var def = raw.Trim('\'', '"');

            string type = numeric ? "Number"
                : Regex.IsMatch(name, @"target|host|ip|url|rhost", RegexOptions.IgnoreCase) ? "Target"
                : Regex.IsMatch(name, @"file|path|wordlist|dir", RegexOptions.IgnoreCase) ? "FilePath"
                : "Text";

            r.Parameters.Add(new Detected { Key = name, Label = name, Type = type, Default = def });
            found++;
        }
        if (found > 0)
            r.Notes.Add($"Found {found} hardcoded variable(s) — surfaced as fields. To make them settable at runtime, parameterize the script (add argparse) using the Script pane.");
    }

    // --- sys.argv[N] positionals ---
    private static void ScanArgv(string code, Result r)
    {
        var idxs = Regex.Matches(code, @"sys\.argv\[(?<n>\d+)\]")
                        .Select(m => int.Parse(m.Groups["n"].Value))
                        .Where(n => n >= 1).Distinct().OrderBy(n => n).ToList();
        foreach (var n in idxs)
        {
            var key = $"arg{n}";
            if (r.Parameters.Any(p => p.Key == key)) continue;
            r.Parameters.Add(new Detected { Key = key, Label = $"argument {n}", Type = "Text" });
            r.ArgTemplate.Add($"{{{{{key}}}}}");
        }
    }
}
