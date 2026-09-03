using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Builtin;

/// <summary>
/// Dictionary cracking via hashcat or john on the executor (normally Kali), using a SQL
/// wordlist (auto-deployed for the Wordlist parameter). Cracked hashes become findings.
/// Authorized use only.
/// </summary>
public sealed class HashcatTool : ITool
{
    public ToolMetadata Metadata { get; } = new()
    {
        Id = "hashcat",
        Name = "Hashcat / John (crack)",
        Category = ToolCategory.Credential,
        Description = "Dictionary crack hashes with hashcat or john using a SQL wordlist.",
        Runner = "builtin",
        DefaultExecutor = ExecutorKind.Ssh,
        Tags = new[] { "crack", "hashcat", "john", "password", "hash", "credential", "gpu" }
    };

    public IReadOnlyList<ToolParameter> Parameters { get; } = new List<ToolParameter>
    {
        new() { Key = "hashes", Label = "Hashes (one per line)", Type = ParameterType.Multiline, Required = true },
        new() { Key = "hashType", Label = "Hash type", Type = ParameterType.Choice, Default = "0 MD5",
                Options = new[] { "0 MD5","100 SHA1","1400 SHA2-256","1700 SHA2-512","1000 NTLM","3000 LM",
                                  "500 md5crypt","1800 sha512crypt","7400 sha256crypt","3200 bcrypt","900 MD4",
                                  "5600 NetNTLMv2","13100 Kerberos-TGS","18200 Kerberos-ASREP","22000 WPA-PBKDF2","160 HMAC-SHA1" },
                Help = "hashcat -m mode (the number is used; ignored for john)." },
        new() { Key = "wordlist", Label = "Wordlist (SQL or path)", Type = ParameterType.Wordlist, Required = true },
        new() { Key = "rules", Label = "Rules file (optional)", Type = ParameterType.Text, Default = "",
                Help = "e.g. /usr/share/hashcat/rules/best64.rule" },
        new() { Key = "engine", Label = "Engine", Type = ParameterType.Choice, Options = new[] { "hashcat", "john" }, Default = "hashcat" },
        new() { Key = "device", Label = "Compute device", Type = ParameterType.Choice, Options = new[] { "auto", "GPU", "CPU" }, Default = "auto",
                Help = "Coarse type filter. To target specific GPUs, pick them in Settings ▸ GPU acceleration (that overrides this)." },
        new() { Key = "listDevices", Label = "List devices first (hashcat -I)", Type = ParameterType.Bool, Default = false },
        new() { Key = "force", Label = "Force (needed for CPU-only / VM)", Type = ParameterType.Bool, Default = true },
        new() { Key = "extra", Label = "Extra flags", Type = ParameterType.Text, Default = "" },
    };

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = Metadata.Id };
        var hashes = (ctx.Get("hashes") ?? "").Replace("\r", "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var wl = ctx.Get("wordlist");
        if (hashes.Length == 0 || string.IsNullOrWhiteSpace(wl)) { run.Error = "Need hashes and a wordlist."; return run; }
        var exec = ctx.Executor;

        // write hashes to a file on the host
        await exec.RunAsync($"printf '%s\\n' {string.Join(' ', hashes.Select(Q))} > /tmp/rf_hashes.txt", null, null, ct);

        var engine = ctx.Get("engine") ?? "hashcat";
        var extra = ctx.Get("extra") ?? "";

        // optional device listing (hashcat backends)
        if (ctx.GetBool("listDevices") && engine == "hashcat")
        {
            var dev = await exec.RunAsync("hashcat -I 2>&1 | grep -iE 'Backend Device|Type|Name' | head -30", null, output, ct);
            run.Findings.Add(new Finding { Title = "Compute devices (hashcat -I)", Severity = Severity.Info,
                Category = "Info", Description = dev.StdOut.Trim() });
        }

        string cmd;
        if (engine == "john")
        {
            cmd = "command -v john >/dev/null || { echo RF_NO_ENGINE; exit 0; }; " +
                  $"john --wordlist={Q(wl)} {extra} /tmp/rf_hashes.txt 2>&1; echo '=== CRACKED ==='; " +
                  "john --show /tmp/rf_hashes.txt 2>/dev/null";
        }
        else
        {
            var mode = (ctx.Get("hashType") ?? "0").Trim().Split(' ')[0];
            var rules = ctx.Get("rules");
            var ruleArg = string.IsNullOrWhiteSpace(rules) ? "" : $"-r {Q(rules)}";
            var device = ctx.Get("device") ?? "auto";
            // Explicit GPU device selection (Settings ▸ GPU acceleration) wins over the coarse type filter.
            var gpuIds = (ctx.Get("gpuIds") ?? "").Trim();
            string devArg;
            if (gpuIds.Length > 0)
            {
                var backend = ctx.GetBool("gpuIgnoreOpenCL") ? "--backend-ignore-opencl " : "";
                devArg = $"{backend}-d {gpuIds}";
            }
            else
            {
                devArg = device == "GPU" ? "-D 2" : device == "CPU" ? "-D 1" : "";   // -D: 1=CPU,2=GPU
            }
            var forceArg = ctx.GetBool("force") ? "--force" : "";
            cmd = "command -v hashcat >/dev/null || { echo RF_NO_ENGINE; exit 0; }; rm -f /tmp/rf_cracked.txt; " +
                  $"hashcat -m {mode} -a 0 /tmp/rf_hashes.txt {Q(wl)} {ruleArg} {devArg} {forceArg} {extra} -o /tmp/rf_cracked.txt --potfile-disable --quiet 2>&1; " +
                  "echo '=== CRACKED ==='; cat /tmp/rf_cracked.txt 2>/dev/null";
        }

        output.Report($"[crack] {engine} on {hashes.Length} hash(es)…");
        var r = await exec.RunAsync(cmd, null, output, ct);
        run.StdOut = r.StdOut;
        if (r.StdOut.Contains("RF_NO_ENGINE")) { run.Error = $"{engine} not installed on the host."; output.Report("[crack] " + run.Error); return run; }

        var idx = r.StdOut.IndexOf("=== CRACKED ===", StringComparison.Ordinal);
        var crackedBlock = idx >= 0 ? r.StdOut[(idx + 15)..] : "";
        int n = 0;
        foreach (var line in crackedBlock.Split('\n'))
        {
            var s = line.Trim();
            if (s.Length == 0 || s.Contains(':') == false) continue;
            var plain = s[(s.LastIndexOf(':') + 1)..];
            run.Findings.Add(new Finding
            {
                Title = $"Cracked: {plain}", Severity = Severity.High, Category = "Credential",
                Source = engine, Description = s, ReproSteps = $"{engine} recovered plaintext '{plain}'"
            });
            n++;
        }
        output.Report($"[crack] {n} hash(es) cracked");
        if (n == 0) output.Report("[crack] no hashes cracked with this wordlist.");
        return run;
    }

    private static string Q(string s) => "'" + s.Replace("'", "'\\''") + "'";
}
