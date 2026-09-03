using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using RangeForge.Core.Models;
using RangeForge.Data;

namespace RangeForge.App.Services;

/// <summary>
/// Exports/imports a full engagement (targets + notes + loot + evidence images + findings)
/// as a single portable JSON bundle. Evidence images are embedded as base64 so the file
/// is self-contained.
/// </summary>
public static class EngagementIO
{
    public sealed class Bundle
    {
        public string Format { get; set; } = "rangeforge-engagement";
        public int Version { get; set; } = 1;
        public string? Operator { get; set; }
        public DateTime ExportedUtc { get; set; } = DateTime.UtcNow;
        public List<TargetDto> Targets { get; set; } = new();
    }
    public sealed class TargetDto
    {
        public string? Name { get; set; }
        public string Address { get; set; } = "";
        public string? Os { get; set; }
        public string? Tags { get; set; }
        public string? Notes { get; set; }
        public List<LootDto> Loot { get; set; } = new();
        public List<EvidenceDto> Evidence { get; set; } = new();
        public List<FindingDto> Findings { get; set; } = new();
    }
    public sealed class LootDto { public string? Type { get; set; } public string? Value { get; set; } public string? Note { get; set; } }
    public sealed class EvidenceDto { public string? Caption { get; set; } public string? FileName { get; set; } public string? Base64 { get; set; } }
    public sealed class FindingDto
    {
        public string Title { get; set; } = "";
        public string Severity { get; set; } = "Info";
        public string? Category { get; set; }
        public string? Source { get; set; }
        public double? Cvss { get; set; }
        public string? Description { get; set; }
        public string? ReproSteps { get; set; }
    }

    private static readonly JsonSerializerOptions Opts = new() { WriteIndented = true };

    public static async Task<string> ExportAsync(TargetRepository targets, JobRepository jobs, string? op, CancellationToken ct = default)
    {
        var bundle = new Bundle { Operator = op };
        foreach (var t in await targets.ListAsync(ct))
        {
            var dto = new TargetDto { Name = t.Name, Address = t.Address, Os = t.Os, Tags = t.Tags, Notes = t.Notes };
            foreach (var l in await targets.ListLootAsync(t.Id, ct))
                dto.Loot.Add(new LootDto { Type = l.Type, Value = l.Value, Note = l.Note });
            foreach (var ev in await targets.ListEvidenceAsync(t.Id, ct))
            {
                string? b64 = null;
                try { if (ev.Path is not null && File.Exists(ev.Path)) b64 = Convert.ToBase64String(await File.ReadAllBytesAsync(ev.Path, ct)); } catch { }
                dto.Evidence.Add(new EvidenceDto { Caption = ev.Caption, FileName = ev.Path is null ? null : Path.GetFileName(ev.Path), Base64 = b64 });
            }
            foreach (var f in await jobs.GetFindingsByTargetAsync(t.Address, ct))
                dto.Findings.Add(new FindingDto { Title = f.Title, Severity = f.Severity.ToString(), Category = f.Category, Source = f.Source, Cvss = f.Cvss, Description = f.Description, ReproSteps = f.ReproSteps });
            bundle.Targets.Add(dto);
        }
        return JsonSerializer.Serialize(bundle, Opts);
    }

    /// <summary>Returns (targetsImported, findingsImported, evidenceImported).</summary>
    public static async Task<(int, int, int)> ImportAsync(string json, TargetRepository targets, JobRepository jobs, string evidenceDir, CancellationToken ct = default)
    {
        var bundle = JsonSerializer.Deserialize<Bundle>(json) ?? throw new InvalidDataException("Not a valid engagement bundle.");
        int nt = 0, nf = 0, ne = 0;
        Directory.CreateDirectory(evidenceDir);
        foreach (var t in bundle.Targets)
        {
            if (string.IsNullOrWhiteSpace(t.Address)) continue;
            var id = await targets.CreateAsync(t.Name, t.Address, ct);
            nt++;
            if (t.Os is not null || t.Tags is not null) await targets.UpdateMetaAsync(id, t.Os, t.Tags, ct);
            if (!string.IsNullOrEmpty(t.Notes)) await targets.UpdateNotesAsync(id, t.Notes, ct);
            foreach (var l in t.Loot)
                await targets.AddLootAsync(id, l.Type ?? "note", l.Value ?? "", l.Note, ct);
            foreach (var ev in t.Evidence)
            {
                if (string.IsNullOrEmpty(ev.Base64)) continue;
                try
                {
                    var fn = $"import_{Guid.NewGuid():N}_{ev.FileName ?? "evidence.png"}";
                    var path = Path.Combine(evidenceDir, fn);
                    await File.WriteAllBytesAsync(path, Convert.FromBase64String(ev.Base64), ct);
                    await targets.AddEvidenceAsync(id, ev.Caption ?? "", path, ct);
                    ne++;
                }
                catch { }
            }
            if (t.Findings.Count > 0)
            {
                var jobId = await jobs.CreateAsync("engagement-import", "import", null, t.Address, null, null, ct);
                var run = new ToolRun { JobId = jobId, ToolId = "engagement-import", ExitCode = 0 };
                foreach (var f in t.Findings)
                {
                    run.Findings.Add(new Finding
                    {
                        Title = f.Title,
                        Severity = Enum.TryParse<Severity>(f.Severity, out var s) ? s : Severity.Info,
                        Category = f.Category, Target = t.Address, Source = f.Source ?? "import",
                        Cvss = f.Cvss, Description = f.Description, ReproSteps = f.ReproSteps
                    });
                    nf++;
                }
                await jobs.CompleteAsync(run, "imported", ct);
            }
        }
        return (nt, nf, ne);
    }
}
