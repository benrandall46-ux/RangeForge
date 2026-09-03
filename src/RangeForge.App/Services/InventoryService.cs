using System.Text.RegularExpressions;
using RangeForge.Core.Abstractions;
using RangeForge.Data;

namespace RangeForge.App.Services;

/// <summary>Collects basic asset inventory from a host over its executor (SSH or WinRM).</summary>
public static class InventoryService
{
    private const string LinuxCmd =
        "echo \"OS=$(uname -sr)\"; echo \"HOST=$(hostname)\"; echo \"IP=$(hostname -I 2>/dev/null)\"; " +
        "echo \"UP=$(uptime -p 2>/dev/null)\"; echo \"MEM=$(free -m 2>/dev/null | awk '/Mem:/{print $2}')\"; " +
        "echo \"DPCT=$(df / | tail -1 | awk '{print $5}' | tr -d '%')\"; " +
        "echo \"DISK=$(df -h / | tail -1 | awk '{print $5\" of \"$2}')\"";

    private const string WinCmd =
        "$o=Get-CimInstance Win32_OperatingSystem; $c=Get-CimInstance Win32_ComputerSystem; " +
        "$d=Get-CimInstance Win32_LogicalDisk -Filter \"DeviceID='C:'\"; " +
        "$ip=(Get-NetIPAddress -AddressFamily IPv4 | Where-Object {$_.IPAddress -ne '127.0.0.1'} | Select-Object -First 1 -ExpandProperty IPAddress); " +
        "Write-Output \"OS=$($o.Caption)\"; Write-Output \"HOST=$($c.Name)\"; Write-Output \"IP=$ip\"; " +
        "Write-Output \"UP=$((Get-Date)-$o.LastBootUpTime)\"; Write-Output \"MEM=$([math]::Round($o.TotalVisibleMemorySize/1024))\"; " +
        "$u=[math]::Round(($d.Size-$d.FreeSpace)/$d.Size*100); Write-Output \"DPCT=$u\"; " +
        "Write-Output \"DISK=$u% of $([math]::Round($d.Size/1GB))GB\"";

    public static async Task<Asset> CollectAsync(ICommandExecutor exec, string kind, string hostName,
        string address, CancellationToken ct = default)
    {
        var asset = new Asset { HostName = hostName, Kind = kind, Address = address, LastSeenUtc = DateTime.UtcNow };
        try
        {
            var cmd = kind.Equals("winrm", StringComparison.OrdinalIgnoreCase) ? WinCmd : LinuxCmd;
            var r = await exec.RunAsync(cmd, null, null, ct);
            var kv = ParseKv(r.StdOut);
            asset.Reachable = kv.Count > 0;
            asset.Os = Get(kv, "OS");
            asset.IpAddresses = Get(kv, "IP")?.Trim();
            asset.Uptime = Get(kv, "UP")?.Trim();
            if (int.TryParse(Get(kv, "MEM"), out var mem)) asset.MemMB = mem;
            if (int.TryParse(Get(kv, "DPCT"), out var dp)) asset.DiskUsedPct = dp;
            asset.DiskInfo = Get(kv, "DISK");
        }
        catch { asset.Reachable = false; }
        return asset;
    }

    private static Dictionary<string, string> ParseKv(string stdout)
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in stdout.Split('\n'))
        {
            var m = Regex.Match(line.Trim(), @"^(?<k>[A-Z]+)=(?<v>.*)$");
            if (m.Success) d[m.Groups["k"].Value] = m.Groups["v"].Value.Trim();
        }
        return d;
    }

    private static string? Get(Dictionary<string, string> d, string k) =>
        d.TryGetValue(k, out var v) && v.Length > 0 ? v : null;
}
