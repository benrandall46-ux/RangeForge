using RangeForge.Core.Abstractions;

namespace RangeForge.Core.Models;

/// <summary>Everything a tool needs to run: the form values plus the executor to run on.</summary>
public sealed class ToolContext
{
    public required IReadOnlyDictionary<string, string?> Values { get; init; }
    public required ICommandExecutor Executor { get; init; }
    /// <summary>The resolved target (host/IP/URL) for this run, if any. Already scope-checked.</summary>
    public string? Target { get; init; }
    /// <summary>Working directory / where artifacts should land on the executor.</summary>
    public string? WorkingDirectory { get; init; }

    public string? Get(string key) => Values.TryGetValue(key, out var v) ? v : null;
    public bool GetBool(string key) => bool.TryParse(Get(key), out var b) && b;
    public int GetInt(string key, int fallback = 0) => int.TryParse(Get(key), out var i) ? i : fallback;
}

/// <summary>Outcome of a single tool run.</summary>
public sealed class ToolRun
{
    public long JobId { get; set; }
    public string ToolId { get; init; } = "";
    public string? CommandLine { get; set; }
    public int ExitCode { get; set; }
    public string StdOut { get; set; } = "";
    public string StdErr { get; set; } = "";
    public string? Error { get; set; }
    public List<Finding> Findings { get; } = new();
    public bool Success => ExitCode == 0 && Error is null;
}
