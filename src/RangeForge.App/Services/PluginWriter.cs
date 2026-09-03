using System.IO;
using System.Text.Json;
using RangeForge.Plugins.Manifest;

namespace RangeForge.App.Services;

/// <summary>
/// Writes a plugin folder from the in-app editor: creates plugins/&lt;id&gt;/, copies
/// the user's chosen script/binary into it, and emits tool.json. The user supplies
/// the script — RangeForge only registers it, so nothing sensitive is generated here.
/// </summary>
public static class PluginWriter
{
    public sealed class Draft
    {
        public string Id = "";
        public string Name = "";
        public string Category = "Utility";
        public string? Description;
        public string? Version = "1.0";
        public string Runner = "python";          // python | binary
        public string DefaultExecutor = "local";  // local | kali
        public List<string> Tags = new();
        public string? SourceFilePath;            // the script/binary the user picked (new tool)
        public List<ManifestParameter> Parameters = new();
        public List<string> ArgTemplate = new();
        public List<string> StdinPrompts = new();
        public string? FindingRegex;

        // --- edit mode ---
        public string? ExistingFolder;            // set when editing an existing tool
        public string? Entry;                     // existing entry filename
        public string? ScriptContent;             // edited script text to write back
    }

    /// <summary>Returns the folder written. Throws on invalid input.</summary>
    public static string Save(Draft d, string pluginsRoot)
    {
        if (string.IsNullOrWhiteSpace(d.Id))
            throw new ArgumentException("Tool id is required.");
        if (!System.Text.RegularExpressions.Regex.IsMatch(d.Id, "^[a-zA-Z0-9_-]+$"))
            throw new ArgumentException("Id may only contain letters, numbers, '-' and '_'.");
        if (string.IsNullOrWhiteSpace(d.Name))
            throw new ArgumentException("Tool name is required.");

        string folder;
        string entry;

        if (!string.IsNullOrWhiteSpace(d.ExistingFolder))
        {
            // EDIT: keep folder + entry, optionally rewrite the script text.
            folder = d.ExistingFolder;
            Directory.CreateDirectory(folder);
            entry = d.Entry ?? throw new ArgumentException("Missing entry file for edit.");
        }
        else
        {
            // NEW: copy the chosen script into plugins/<id>/.
            folder = Path.Combine(pluginsRoot, d.Id);
            Directory.CreateDirectory(folder);
            if (string.IsNullOrWhiteSpace(d.SourceFilePath))
                throw new ArgumentException("Pick the script/binary file to import.");
            if (!File.Exists(d.SourceFilePath))
                throw new FileNotFoundException("Script not found.", d.SourceFilePath);
            entry = Path.GetFileName(d.SourceFilePath);
            var dest = Path.Combine(folder, entry);
            var srcFull = Path.GetFullPath(d.SourceFilePath);
            if (!string.Equals(srcFull, Path.GetFullPath(dest), StringComparison.OrdinalIgnoreCase))
                File.Copy(srcFull, dest, overwrite: true);
        }

        // Write edited script text back (edit mode, or a tweaked new import).
        if (d.ScriptContent is not null)
            File.WriteAllText(Path.Combine(folder, entry), d.ScriptContent);

        var manifest = new ToolManifest
        {
            Id = d.Id.Trim(),
            Name = d.Name.Trim(),
            Category = d.Category,
            Description = d.Description,
            Version = d.Version,
            Runner = d.Runner,
            Entry = entry,
            DefaultExecutor = d.DefaultExecutor,
            Tags = d.Tags,
            Parameters = d.Parameters,
            ArgTemplate = d.ArgTemplate,
            StdinPrompts = d.StdinPrompts,
            FindingRegex = string.IsNullOrWhiteSpace(d.FindingRegex) ? null : d.FindingRegex
        };

        var json = JsonSerializer.Serialize(manifest, new JsonSerializerOptions
        {
            WriteIndented = true,
            DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
        });
        File.WriteAllText(Path.Combine(folder, "tool.json"), json);
        return folder;
    }
}
