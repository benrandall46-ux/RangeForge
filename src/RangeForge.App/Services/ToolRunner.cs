using System.IO;
using System.Text.Json;
using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;
using RangeForge.Core.Scope;
using RangeForge.Data;
using RangeForge.Execution;

namespace RangeForge.App.Services;

/// <summary>Result of a <see cref="ToolRunner"/> attempt: whether it started, why it was blocked, and the run.</summary>
public sealed class RunOutcome
{
    /// <summary>False when the scope guard blocked the run before it began.</summary>
    public bool Started { get; init; }
    public string? BlockReason { get; init; }   // set when scope blocks the run
    public ToolRun? Run { get; init; }
}

/// <summary>
/// Central pipeline: resolve target → scope-check → pick executor → run tool →
/// persist job + findings. The UI calls this; nothing runs that doesn't pass here.
/// </summary>
public sealed class ToolRunner
{
    private readonly AppConfig _cfg;
    private readonly ScopeRepository? _scope;
    private readonly JobRepository? _jobs;
    private readonly WordlistRepository? _wordlists;

    public ToolRunner(AppConfig cfg, ScopeRepository? scope, JobRepository? jobs, WordlistRepository? wordlists = null)
    {
        _cfg = cfg; _scope = scope; _jobs = jobs; _wordlists = wordlists;
    }

    public const string LocalName = "Local";

    public ICommandExecutor BuildExecutor(string executorName)
    {
        if (string.Equals(executorName, LocalName, StringComparison.OrdinalIgnoreCase))
            return new LocalExecutor();
        var h = _cfg.FindHost(executorName)
                ?? throw new InvalidOperationException($"No host '{executorName}' configured.");
        return ExecutorFactory.Build(h);
    }

    private async Task ResolveWordlistAsync(string key, Dictionary<string, string?> values,
        string executorName, bool remote, IProgress<string> output, CancellationToken ct)
    {
        var name = values.TryGetValue(key, out var v) ? v : null;
        if (string.IsNullOrWhiteSpace(name)) return;
        if (name.Contains('/') || name.Contains('\\')) return;   // already a path
        if (_wordlists is null) { output.Report($"[wordlist] SQL unavailable; using '{name}' as-is"); return; }

        string? content;
        try { content = await _wordlists.GetContentByNameAsync(name, ct); }
        catch (Exception ex) { output.Report($"[wordlist] {ex.Message}"); return; }
        if (content is null) { output.Report($"[wordlist] '{name}' not in SQL; using as-is"); return; }

        if (remote)
        {
            var h = _cfg.FindHost(executorName);
            if (h is null) return;
            var rel = $"{_cfg.RemotePluginRoot.TrimEnd('/')}/wordlists/{name}".TrimStart('~', '/');
            var deployer = new SshDeployer(new SshSettings
            {
                Host = h.Host, Port = h.Port, Username = h.Username,
                Password = h.AuthMethod == "password" ? h.Password : null,
                PrivateKeyPath = h.AuthMethod == "key" ? h.PrivateKeyPath : null,
                PrivateKeyPassphrase = h.KeyPassphrase
            });
            await deployer.UploadTextAsync(rel, content, ct);
            values[key] = rel;
            output.Report($"[wordlist] deployed '{name}' -> {rel} on {h.Name}");
        }
        else
        {
            var dir = Path.Combine(Path.GetTempPath(), "rangeforge_wl");
            Directory.CreateDirectory(dir);
            var local = Path.Combine(dir, name);
            await File.WriteAllTextAsync(local, content, ct);
            values[key] = local;
            output.Report($"[wordlist] materialized '{name}' -> {local}");
        }
    }

    /// <summary>Find the target-typed parameter's value, if the tool has one.</summary>
    public static string? ResolveTarget(ITool tool, IReadOnlyDictionary<string, string?> values)
    {
        var p = tool.Parameters.FirstOrDefault(x => x.Type == ParameterType.Target);
        return p is null ? null : (values.TryGetValue(p.Key, out var v) ? v : null);
    }

    public async Task<RunOutcome> RunAsync(
        ITool tool,
        IReadOnlyDictionary<string, string?> values,
        string executorName,
        IProgress<string> output,
        CancellationToken ct)
    {
        var target = ResolveTarget(tool, values);

        // Passive OSINT (WHOIS/DNS/geolocation/registration data) is legal against any public
        // target and queries third-party data providers rather than touching the target, so it is
        // exempt from the scope allowlist. Active tools remain fail-closed.
        bool passiveOsint = tool.Metadata.Category == ToolCategory.Osint;

        // --- SCOPE GATE (fail-closed) ---
        if (target is not null && !passiveOsint)
        {
            var profile = _scope is null ? null : await _scope.GetActiveAsync(ct);
            var decision = ScopeGuard.Check(target, profile);
            output.Report($"[scope] {decision.Reason}");
            if (!decision.Allowed)
                return new RunOutcome { Started = false, BlockReason = decision.Reason };
        }
        else if (target is not null && passiveOsint)
        {
            output.Report($"[scope] passive OSINT — scope check skipped for {target} (lookups are legal on public data).");
        }

        var executor = BuildExecutor(executorName);
        bool remote = !string.Equals(executorName, LocalName, StringComparison.OrdinalIgnoreCase);

        // Resolve Wordlist-type params: materialize SQL wordlists to a real path
        // (local temp file, or SFTP-deployed to the host) and substitute the path.
        var resolved = new Dictionary<string, string?>(values);
        foreach (var p in tool.Parameters.Where(p => p.Type == ParameterType.Wordlist))
            await ResolveWordlistAsync(p.Key, resolved, executorName, remote, output, ct);

        // GPU acceleration: expose the operator's selected devices to GPU-capable tools.
        if (tool.Metadata.Tags.Contains("gpu"))
        {
            resolved["gpuIds"] = _cfg.SelectedGpuIds;
            resolved["gpuIgnoreOpenCL"] = _cfg.GpuIgnoreOpenCL.ToString();
            if (!string.IsNullOrWhiteSpace(_cfg.SelectedGpuIds))
                output.Report($"[gpu] using device(s) {_cfg.SelectedGpuIds}{(_cfg.GpuIgnoreOpenCL ? " (CUDA)" : "")}");
        }

        // OSINT: supply a stored provider key when the tool has the matching (blank) parameter.
        if (tool.Metadata.Category == ToolCategory.Osint
            && _cfg.OsintKeys.TryGetValue("numverify", out var nvKey) && !string.IsNullOrWhiteSpace(nvKey)
            && resolved.ContainsKey("numverifyKey") && string.IsNullOrWhiteSpace(resolved["numverifyKey"]))
        {
            resolved["numverifyKey"] = nvKey;
        }

        var ctx = new ToolContext
        {
            Values = resolved,
            Executor = executor,
            Target = target,
            WorkingDirectory = remote
                ? $"{_cfg.RemotePluginRoot.TrimEnd('/')}/{tool.Metadata.Id}"
                : null
        };

        var paramsJson = JsonSerializer.Serialize(resolved);
        long jobId = 0;
        var activeName = _scope is null ? null : (await _scope.GetActiveAsync(ct))?.Name;
        if (_jobs is not null)
            jobId = await _jobs.CreateAsync(tool.Metadata.Id, executor.Name, activeName, target, paramsJson, null, ct);

        ToolRun run;
        try
        {
            run = await tool.ExecuteAsync(ctx, output, ct);
        }
        catch (OperationCanceledException)
        {
            run = new ToolRun { ToolId = tool.Metadata.Id, Error = "Canceled by user." };
        }
        catch (Exception ex)
        {
            run = new ToolRun { ToolId = tool.Metadata.Id, Error = ex.Message };
            output.Report($"[error] {ex.Message}");
        }

        run.JobId = jobId;
        if (_jobs is not null && jobId > 0)
        {
            var status = run.Error is not null ? "failed" : (run.Success ? "done" : "failed");
            try { await _jobs.CompleteAsync(run, status, ct); }
            catch (Exception ex) { output.Report($"[db] Could not persist job: {ex.Message}"); }
        }

        return new RunOutcome { Started = true, Run = run };
    }
}
