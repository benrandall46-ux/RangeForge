using Microsoft.Data.SqlClient;

namespace RangeForge.Data;

public sealed class Asset
{
    public string HostName { get; set; } = "";
    public string? Kind { get; set; }
    public string? Address { get; set; }
    public string? Os { get; set; }
    public string? IpAddresses { get; set; }
    public string? Uptime { get; set; }
    public int? MemMB { get; set; }
    public int? DiskUsedPct { get; set; }
    public string? DiskInfo { get; set; }
    public bool? Reachable { get; set; }
    public DateTime? LastSeenUtc { get; set; }
}

/// <summary>Persists RMM host inventory / last-seen state.</summary>
public sealed class AssetRepository
{
    private readonly RangeForgeDb _db;
    public AssetRepository(RangeForgeDb db) => _db = db;

    public async Task EnsureAsync(CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(@"
            IF OBJECT_ID('dbo.Assets') IS NULL
            CREATE TABLE dbo.Assets (
                HostName NVARCHAR(100) NOT NULL PRIMARY KEY, Kind NVARCHAR(10) NULL,
                Address NVARCHAR(255) NULL, Os NVARCHAR(255) NULL, IpAddresses NVARCHAR(400) NULL,
                Uptime NVARCHAR(100) NULL, MemMB INT NULL, DiskUsedPct INT NULL, DiskInfo NVARCHAR(400) NULL,
                Reachable BIT NULL, LastSeenUtc DATETIME2 NULL,
                UpdatedUtc DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME());", conn);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task UpsertAsync(Asset a, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(@"
            MERGE dbo.Assets AS t USING (SELECT @h AS HostName) AS s ON t.HostName=s.HostName
            WHEN MATCHED THEN UPDATE SET Kind=@k,Address=@a,Os=@os,IpAddresses=@ip,Uptime=@up,
                 MemMB=@mem,DiskUsedPct=@dp,DiskInfo=@di,Reachable=@r,LastSeenUtc=@ls,UpdatedUtc=SYSUTCDATETIME()
            WHEN NOT MATCHED THEN INSERT(HostName,Kind,Address,Os,IpAddresses,Uptime,MemMB,DiskUsedPct,DiskInfo,Reachable,LastSeenUtc)
                 VALUES(@h,@k,@a,@os,@ip,@up,@mem,@dp,@di,@r,@ls);", conn);
        cmd.Parameters.AddWithValue("@h", a.HostName);
        cmd.Parameters.AddWithValue("@k", (object?)a.Kind ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@a", (object?)a.Address ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@os", (object?)a.Os ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@ip", (object?)a.IpAddresses ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@up", (object?)a.Uptime ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@mem", (object?)a.MemMB ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@dp", (object?)a.DiskUsedPct ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@di", (object?)a.DiskInfo ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@r", (object?)a.Reachable ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@ls", (object?)a.LastSeenUtc ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<Dictionary<string, Asset>> LoadAllAsync(CancellationToken ct = default)
    {
        var map = new Dictionary<string, Asset>(StringComparer.OrdinalIgnoreCase);
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(@"SELECT HostName,Kind,Address,Os,IpAddresses,Uptime,MemMB,DiskUsedPct,DiskInfo,Reachable,LastSeenUtc FROM dbo.Assets", conn);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            map[r.GetString(0)] = new Asset
            {
                HostName = r.GetString(0),
                Kind = r.IsDBNull(1) ? null : r.GetString(1),
                Address = r.IsDBNull(2) ? null : r.GetString(2),
                Os = r.IsDBNull(3) ? null : r.GetString(3),
                IpAddresses = r.IsDBNull(4) ? null : r.GetString(4),
                Uptime = r.IsDBNull(5) ? null : r.GetString(5),
                MemMB = r.IsDBNull(6) ? null : r.GetInt32(6),
                DiskUsedPct = r.IsDBNull(7) ? null : r.GetInt32(7),
                DiskInfo = r.IsDBNull(8) ? null : r.GetString(8),
                Reachable = r.IsDBNull(9) ? null : r.GetBoolean(9),
                LastSeenUtc = r.IsDBNull(10) ? null : r.GetDateTime(10),
            };
        return map;
    }
}
