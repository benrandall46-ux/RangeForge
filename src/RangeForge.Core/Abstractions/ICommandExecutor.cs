namespace RangeForge.Core.Abstractions;

/// <summary>Result of running a single command line.</summary>
public sealed class CommandResult
{
    public int ExitCode { get; set; }
    public string StdOut { get; set; } = "";
    public string StdErr { get; set; } = "";
    public string CommandLine { get; set; } = "";
    public bool TimedOut { get; set; }
}

/// <summary>
/// Runs a command somewhere — Local (Windows process) or Remote (Kali over SSH).
/// Tools depend only on this, so the same tool runs on either target unchanged.
/// </summary>
public interface ICommandExecutor
{
    string Name { get; }

    /// <summary>
    /// Run a command. <paramref name="onOutput"/> receives lines live as they arrive
    /// (stdout and stderr, interleaved) so the UI can stream. <paramref name="stdinLines"/>
    /// feeds interactive prompts (scripts using input()) in order.
    /// </summary>
    Task<CommandResult> RunAsync(
        string command,
        IEnumerable<string>? stdinLines = null,
        IProgress<string>? onOutput = null,
        CancellationToken ct = default);

    /// <summary>Quick reachability / auth check.</summary>
    Task<bool> TestConnectionAsync(CancellationToken ct = default);
}
