namespace RangeForge.Core.Models;

/// <summary>
/// The kind of UI control the shell renders for a parameter, and how its value
/// is validated/marshalled onto the command line.
/// </summary>
public enum ParameterType
{
    Text,       // single-line string
    Multiline,  // textarea
    Number,     // numeric (int/double)
    Bool,       // checkbox -> "true"/"false"
    Choice,     // dropdown, uses Options
    FilePath,   // file picker (path valid on the chosen executor)
    Target,     // host/IP/URL — the value the ScopeGuard checks
    PortSpec,   // nmap-style port spec: 80,443 or 1-1024 or - (all)
    Secret,     // password box; never logged, never persisted in cleartext
    Wordlist    // dropdown of SQL-stored wordlists; resolved to a real path at run time
}

/// <summary>A single declared input for a tool. Drives the auto-generated form.</summary>
public sealed class ToolParameter
{
    public required string Key { get; init; }
    public required string Label { get; init; }
    public ParameterType Type { get; init; } = ParameterType.Text;
    public string? Help { get; init; }
    public bool Required { get; init; }
    public object? Default { get; init; }
    /// <summary>Options for <see cref="ParameterType.Choice"/> (value = display for now).</summary>
    public IReadOnlyList<string>? Options { get; init; }
    /// <summary>Optional min/max for Number.</summary>
    public double? Min { get; init; }
    public double? Max { get; init; }
}
