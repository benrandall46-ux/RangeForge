using RangeForge.Core.Abstractions;
using RangeForge.Plugins.Builtin;
using RangeForge.Plugins.Manifest;

namespace RangeForge.Plugins;

/// <summary>
/// Discovers every tool available to the shell: built-in C# tools plus any
/// external tools found as plugins/&lt;name&gt;/tool.json manifests.
/// </summary>
public sealed class ToolRegistry
{
    private readonly List<ITool> _tools = new();
    public IReadOnlyList<ITool> Tools => _tools;

    public void LoadBuiltins()
    {
        _tools.Add(new NmapTool());
        _tools.Add(new WebScanTool());
        _tools.Add(new NetworkSweepTool());
        _tools.Add(new AutoReconTool());
        _tools.Add(new MassAutoReconTool());
        _tools.Add(new WebReconTool());
        _tools.Add(new HashcatTool());
        _tools.Add(new CredSprayTool());
        _tools.Add(new GvmScanTool());
        _tools.Add(new IpIntelTool());
        _tools.Add(new DomainIntelTool());
        _tools.Add(new WaybackTool());
        _tools.Add(new DorkGeneratorTool());
        _tools.Add(new HoleheTool());
        _tools.Add(new HarvesterTool());
        _tools.Add(new MaigretTool());
        _tools.Add(new MetadataTool());
        _tools.Add(new BreachCheckTool());
        _tools.Add(new CryptoAddressTool());
        _tools.Add(new AsnRangeTool());
        _tools.Add(new GeoIpBatchTool());
        _tools.Add(new PhoneLookupTool());
    }

    /// <summary>Scan a plugins root for manifests. Skips (and reports) bad manifests.</summary>
    public IReadOnlyList<string> LoadFromDirectory(string pluginsRoot)
    {
        var errors = new List<string>();
        if (!Directory.Exists(pluginsRoot)) return errors;

        foreach (var manifestPath in Directory.EnumerateFiles(pluginsRoot, "tool.json", SearchOption.AllDirectories))
        {
            try
            {
                var manifest = ToolManifest.Load(manifestPath);
                if (_tools.Any(t => t.Metadata.Id == manifest.Id))
                {
                    errors.Add($"Duplicate tool id '{manifest.Id}' in {manifestPath} — skipped.");
                    continue;
                }
                _tools.Add(new ScriptToolAdapter(manifest));
            }
            catch (Exception ex)
            {
                errors.Add($"{manifestPath}: {ex.Message}");
            }
        }
        return errors;
    }

    public ITool? Find(string id) => _tools.FirstOrDefault(t => t.Metadata.Id == id);
}
