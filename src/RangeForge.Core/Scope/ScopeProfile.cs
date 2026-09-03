namespace RangeForge.Core.Scope;

public sealed class ScopeEntry
{
    public int Id { get; set; }
    /// <summary>"cidr" or "domain".</summary>
    public required string EntryType { get; init; }
    public required string Value { get; init; }
    public string? Note { get; init; }
}

public sealed class ScopeProfile
{
    public int Id { get; set; }
    public required string Name { get; init; }
    public bool IsActive { get; set; }
    public List<ScopeEntry> Entries { get; init; } = new();
}
