namespace RangeForge.Core.Models;

public enum Severity { Info, Low, Medium, High, Critical }

/// <summary>
/// Normalized result item. Custom OWASP checks, ZAP, nuclei and nmap all produce
/// these, so one report can cross-reference findings from different engines.
/// </summary>
public sealed class Finding
{
    public long Id { get; set; }
    public long JobId { get; set; }
    public required string Title { get; init; }
    public Severity Severity { get; init; } = Severity.Info;
    public string? Category { get; init; }     // e.g. "A03:2021 Injection"
    public string? Target { get; init; }
    public string? Source { get; init; }       // "custom" | "zap" | "nuclei" | "nmap"
    public double? Cvss { get; init; }
    public string? Request { get; init; }
    public string? Response { get; init; }
    public string? ReproSteps { get; init; }
    public string? Description { get; init; }
}
