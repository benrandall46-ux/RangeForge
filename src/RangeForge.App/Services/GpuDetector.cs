using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using RangeForge.Core.Abstractions;

namespace RangeForge.App.Services;

/// <summary>One compute device the operator can pick for GPU-accelerated tools (hashcat -d).</summary>
public sealed class GpuDevice
{
    public bool Selected { get; set; }
    /// <summary>hashcat backend device ID (what "-d" expects). 1-based.</summary>
    public int Id { get; set; }
    public string Name { get; set; } = "";
    public string Memory { get; set; } = "";
    public string Backend { get; set; } = "";   // CUDA / OpenCL / HIP / nvidia-smi
    public bool IsGpu { get; set; } = true;
}

/// <summary>
/// Detects compute devices on an executor (Local Windows or an SSH host) for GPU acceleration.
/// Prefers the CUDA backend with OpenCL ignored, so hashcat's <c>-d</c> device IDs line up 1:1
/// with the physical GPUs (nvidia-smi order) and there are no CUDA/OpenCL alias duplicates.
/// Falls back to the full <c>hashcat -I</c> device list, then to <c>nvidia-smi</c> for display.
/// </summary>
public static class GpuDetector
{
    public sealed class DetectResult
    {
        public List<GpuDevice> Devices { get; } = new();
        /// <summary>True when IDs come from the CUDA-only backend (ids == physical GPUs). Drives --backend-ignore-opencl.</summary>
        public bool CudaMode { get; set; } = true;
        public string Notes { get; set; } = "";
    }

    public static async Task<DetectResult> DetectAsync(ICommandExecutor exec, CancellationToken ct = default)
    {
        var res = new DetectResult();

        // 1) CUDA-only: device IDs map 1:1 to physical GPUs, no OpenCL aliases.
        var cuda = await SafeRun(exec, "hashcat -I --backend-ignore-opencl 2>&1", ct);
        var cudaDevs = ParseHashcatInfo(cuda, forceGpu: true);
        if (cudaDevs.Count > 0)
        {
            res.Devices.AddRange(cudaDevs);
            res.CudaMode = true;
            res.Notes = "CUDA backend — device IDs match your physical GPUs.";
            return res;
        }

        // 2) Full hashcat -I (OpenCL/HIP). Keep only GPU-type, skip alias duplicates.
        var full = await SafeRun(exec, "hashcat -I 2>&1", ct);
        var fullDevs = ParseHashcatInfo(full, forceGpu: false).Where(d => d.IsGpu).ToList();
        if (fullDevs.Count > 0)
        {
            res.Devices.AddRange(fullDevs);
            res.CudaMode = false;
            res.Notes = "OpenCL/HIP backend device IDs.";
            return res;
        }

        // 3) nvidia-smi — display only (map index -> 1-based CUDA id so selection still works if hashcat is added later).
        var smi = await SafeRun(exec, "nvidia-smi --query-gpu=index,name,memory.total --format=csv,noheader,nounits 2>&1", ct);
        var smiDevs = ParseNvidiaSmi(smi);
        if (smiDevs.Count > 0)
        {
            res.Devices.AddRange(smiDevs);
            res.CudaMode = true;
            res.Notes = "Detected via nvidia-smi. Install hashcat on this host to crack with these GPUs.";
            return res;
        }

        res.Notes = "No GPUs found. Neither 'hashcat -I' nor 'nvidia-smi' returned a device " +
                    "(on a VM this usually means no GPU passthrough).";
        return res;
    }

    private static async Task<string> SafeRun(ICommandExecutor exec, string cmd, CancellationToken ct)
    {
        try
        {
            var r = await exec.RunAsync(cmd, null, null, ct);
            return (r.StdOut ?? "") + "\n" + (r.StdErr ?? "");
        }
        catch { return ""; }
    }

    private static readonly Regex DeviceHeader = new(@"^Backend Device ID\s*#(\d+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static List<GpuDevice> ParseHashcatInfo(string text, bool forceGpu)
    {
        var list = new List<GpuDevice>();
        if (string.IsNullOrWhiteSpace(text)) return list;

        GpuDevice? cur = null;
        var backend = "";
        foreach (var raw in text.Replace("\r", "").Split('\n'))
        {
            var line = raw.Trim();
            if (line.StartsWith("CUDA Info", StringComparison.OrdinalIgnoreCase)) { backend = "CUDA"; continue; }
            if (line.StartsWith("OpenCL Info", StringComparison.OrdinalIgnoreCase)) { backend = "OpenCL"; continue; }
            if (line.StartsWith("HIP Info", StringComparison.OrdinalIgnoreCase)) { backend = "HIP"; continue; }

            var m = DeviceHeader.Match(line);
            if (m.Success)
            {
                cur = new GpuDevice
                {
                    Id = int.Parse(m.Groups[1].Value),
                    Backend = backend,
                    IsGpu = forceGpu || backend is "CUDA" or "HIP",
                };
                // "(Alias: #N)" marks the same physical device seen via another backend — don't list twice.
                if (!line.Contains("Alias", StringComparison.OrdinalIgnoreCase)) list.Add(cur);
                continue;
            }
            if (cur is null) continue;

            if (line.StartsWith("Name", StringComparison.OrdinalIgnoreCase)) cur.Name = AfterColon(line);
            else if (line.StartsWith("Type", StringComparison.OrdinalIgnoreCase)) cur.IsGpu = AfterColon(line).Contains("GPU", StringComparison.OrdinalIgnoreCase);
            else if (line.StartsWith("Memory.Total", StringComparison.OrdinalIgnoreCase) ||
                     line.StartsWith("Global Memory", StringComparison.OrdinalIgnoreCase)) cur.Memory = AfterColon(line);
        }
        return list;
    }

    private static List<GpuDevice> ParseNvidiaSmi(string text)
    {
        var list = new List<GpuDevice>();
        if (string.IsNullOrWhiteSpace(text)) return list;
        foreach (var raw in text.Replace("\r", "").Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0) continue;
            var parts = line.Split(',');
            if (parts.Length < 3) continue;
            if (!int.TryParse(parts[0].Trim(), out var idx)) continue;   // skip error/warning lines
            list.Add(new GpuDevice
            {
                Id = idx + 1,                       // hashcat CUDA device IDs are 1-based
                Name = parts[1].Trim(),
                Memory = parts[2].Trim() + " MB",
                Backend = "nvidia-smi",
                IsGpu = true,
            });
        }
        return list;
    }

    private static string AfterColon(string line)
    {
        var i = line.IndexOf(':');
        return i < 0 ? "" : line[(i + 1)..].Trim();
    }
}
