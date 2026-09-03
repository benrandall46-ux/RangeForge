using System.Text.Json;
using System.Text.Json.Serialization;
using RangeForge.Core.Models;

namespace RangeForge.Plugins.Manifest;

/// <summary>JSON model for an external tool (plugins/&lt;name&gt;/tool.json).</summary>
public sealed class ToolManifest
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Category { get; set; } = "Utility";
    public string? Description { get; set; }
    public string? Version { get; set; }
    /// <summary>python | binary | cpp-dll</summary>
    public string Runner { get; set; } = "python";
    /// <summary>Script/binary/DLL filename relative to the manifest folder.</summary>
    public string Entry { get; set; } = "";
    /// <summary>For runner "cpp-dll": exported C function name (default rangeforge_run).</summary>
    public string Export { get; set; } = "rangeforge_run";
    /// <summary>local | kali</summary>
    public string DefaultExecutor { get; set; } = "local";
    /// <summary>Searchable labels.</summary>
    public List<string> Tags { get; set; } = new();
    public List<ManifestParameter> Parameters { get; set; } = new();
    /// <summary>How form values become CLI args. Tokens like {{target}} are substituted.</summary>
    public List<string> ArgTemplate { get; set; } = new();
    /// <summary>Parameter keys whose values are piped to stdin in order (for input() scripts).</summary>
    public List<string> StdinPrompts { get; set; } = new();
    /// <summary>Optional regex to lift a finding/summary out of stdout.</summary>
    public string? FindingRegex { get; set; }

    /// <summary>Set by the loader: absolute folder holding this manifest + entry.</summary>
    [JsonIgnore] public string LocalFolder { get; set; } = "";

    public static ToolManifest Load(string path)
    {
        var json = File.ReadAllText(path);
        var opts = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
        var m = JsonSerializer.Deserialize<ToolManifest>(json, opts)
                ?? throw new InvalidDataException($"Invalid manifest: {path}");
        m.LocalFolder = Path.GetDirectoryName(Path.GetFullPath(path))!;
        return m;
    }
}

public sealed class ManifestParameter
{
    public string Key { get; set; } = "";
    public string Label { get; set; } = "";
    public string Type { get; set; } = "Text";
    public string? Help { get; set; }
    public bool Required { get; set; }
    public object? Default { get; set; }
    public List<string>? Options { get; set; }

    public ToolParameter ToParameter()
    {
        var type = Enum.TryParse<ParameterType>(Type, ignoreCase: true, out var t) ? t : ParameterType.Text;
        return new ToolParameter
        {
            Key = Key, Label = Label, Type = type, Help = Help,
            Required = Required, Default = Default is JsonElement je ? je.ToString() : Default,
            Options = Options
        };
    }
}
