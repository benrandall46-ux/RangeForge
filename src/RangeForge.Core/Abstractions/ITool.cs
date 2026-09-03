using RangeForge.Core.Models;

namespace RangeForge.Core.Abstractions;

/// <summary>
/// A runnable capability. Built-in C# tools, wrapped binaries (nmap), Python scripts
/// and future C++ modules all implement this (directly, or via an adapter). The shell
/// only ever talks to ITool — that is what makes the toolkit extensible.
/// </summary>
public interface ITool
{
    ToolMetadata Metadata { get; }

    /// <summary>Declared inputs. The shell renders a form from these.</summary>
    IReadOnlyList<ToolParameter> Parameters { get; }

    /// <summary>
    /// Execute against the given context. Report live output through
    /// <paramref name="output"/>; return the run with any parsed findings.
    /// </summary>
    Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct);
}
