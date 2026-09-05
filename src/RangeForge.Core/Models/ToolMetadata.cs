namespace RangeForge.Core.Models;

public enum ToolCategory { Recon, Network, Web, Credential, PostEx, Utility, Reporting, Osint }

/// <summary>Which machine a tool runs on by default.</summary>
public enum ExecutorKind { Local, Ssh }

/// <summary>Static description of a tool, shown in the catalog and used for grouping.</summary>
public sealed class ToolMetadata
{
    public required string Id { get; init; }         // stable, e.g. "nmap", "portscan"
    public required string Name { get; init; }       // display name
    public ToolCategory Category { get; init; } = ToolCategory.Utility;
    public string? Description { get; init; }
    public string? Version { get; init; }
    public ExecutorKind DefaultExecutor { get; init; } = ExecutorKind.Local;
    /// <summary>builtin | python | binary | cpp-dll — how the tool is invoked.</summary>
    public string Runner { get; init; } = "builtin";
    /// <summary>Free-form searchable labels, e.g. "recon", "smb", "quick".</summary>
    public IReadOnlyList<string> Tags { get; init; } = Array.Empty<string>();
}
