using Microsoft.Data.SqlClient;

namespace RangeForge.Data;

public sealed class ScheduleRow
{
    public int Id { get; set; }
    public string Name { get; set; } = "";
    public string ToolId { get; set; } = "";
    public string ExecutorName { get; set; } = "";
    public string? ParamsJson { get; set; }
    public int IntervalMinutes { get; set; } = 60;
    public bool Enabled { get; set; } = true;
    public DateTime? NextRunUtc { get; set; }
    public DateTime? LastRunUtc { get; set; }

    public string NextRun => NextRunUtc?.ToLocalTime().ToString("yyyy-MM-dd HH:mm") ?? "";
    public string LastRun => LastRunUtc?.ToLocalTime().ToString("yyyy-MM-dd HH:mm") ?? "";
}

/// <summary>Stores scheduled tool runs and computes what's due.</summary>
public sealed class ScheduleRepository
{
    private readonly RangeForgeDb _db;
    public ScheduleRepository(RangeForgeDb db) => _db = db;

    public async Task EnsureAsync(CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(@"
            IF OBJECT_ID('dbo.Schedules') IS NULL
            CREATE TABLE dbo.Schedules (
                Id INT IDENTITY(1,1) PRIMARY KEY, Name NVARCHAR(150) NOT NULL,
                ToolId NVARCHAR(100) NOT NULL, ExecutorName NVARCHAR(100) NOT NULL,
                ParamsJson NVARCHAR(MAX) NULL, IntervalMinutes INT NOT NULL DEFAULT 60,
                Enabled BIT NOT NULL DEFAULT 1, NextRunUtc DATETIME2 NULL, LastRunUtc DATETIME2 NULL,
                CreatedUtc DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME());", conn);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<List<ScheduleRow>> ListAsync(CancellationToken ct = default)
    {
        var list = new List<ScheduleRow>();
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(
            "SELECT Id,Name,ToolId,ExecutorName,ParamsJson,IntervalMinutes,Enabled,NextRunUtc,LastRunUtc FROM dbo.Schedules ORDER BY Name", conn);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new ScheduleRow
            {
                Id = r.GetInt32(0), Name = r.GetString(1), ToolId = r.GetString(2), ExecutorName = r.GetString(3),
                ParamsJson = r.IsDBNull(4) ? null : r.GetString(4), IntervalMinutes = r.GetInt32(5),
                Enabled = r.GetBoolean(6),
                NextRunUtc = r.IsDBNull(7) ? null : r.GetDateTime(7),
                LastRunUtc = r.IsDBNull(8) ? null : r.GetDateTime(8),
            });
        return list;
    }

    public async Task<int> CreateAsync(ScheduleRow s, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(@"
            INSERT dbo.Schedules(Name,ToolId,ExecutorName,ParamsJson,IntervalMinutes,Enabled,NextRunUtc)
            OUTPUT INSERTED.Id VALUES(@n,@t,@e,@p,@i,@en,@nr)", conn);
        cmd.Parameters.AddWithValue("@n", s.Name);
        cmd.Parameters.AddWithValue("@t", s.ToolId);
        cmd.Parameters.AddWithValue("@e", s.ExecutorName);
        cmd.Parameters.AddWithValue("@p", (object?)s.ParamsJson ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@i", s.IntervalMinutes);
        cmd.Parameters.AddWithValue("@en", s.Enabled);
        cmd.Parameters.AddWithValue("@nr", (object?)DateTime.UtcNow.AddMinutes(s.IntervalMinutes));
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(ct));
    }

    public async Task SetEnabledAsync(int id, bool enabled, CancellationToken ct = default)
        => await ExecAsync("UPDATE dbo.Schedules SET Enabled=@v, NextRunUtc=CASE WHEN @v=1 THEN DATEADD(minute,IntervalMinutes,SYSUTCDATETIME()) ELSE NextRunUtc END WHERE Id=@id", id, ("@v", enabled), ct);

    public async Task DeleteAsync(int id, CancellationToken ct = default)
        => await ExecAsync("DELETE dbo.Schedules WHERE Id=@id", id, null, ct);

    public async Task MarkRanAsync(int id, int intervalMinutes, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(
            "UPDATE dbo.Schedules SET LastRunUtc=SYSUTCDATETIME(), NextRunUtc=DATEADD(minute,@i,SYSUTCDATETIME()) WHERE Id=@id", conn);
        cmd.Parameters.AddWithValue("@i", intervalMinutes);
        cmd.Parameters.AddWithValue("@id", id);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    /// <summary>Enabled schedules whose NextRunUtc is in the past.</summary>
    public async Task<List<ScheduleRow>> GetDueAsync(CancellationToken ct = default)
        => (await ListAsync(ct)).Where(s => s.Enabled && s.NextRunUtc is not null && s.NextRunUtc <= DateTime.UtcNow).ToList();

    private async Task ExecAsync(string sql, int id, (string, object)? extra, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@id", id);
        if (extra is { } e) cmd.Parameters.AddWithValue(e.Item1, e.Item2);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
