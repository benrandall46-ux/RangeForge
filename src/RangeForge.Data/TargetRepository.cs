using Microsoft.Data.SqlClient;

namespace RangeForge.Data;

public sealed class TargetRow
{
    public int Id { get; set; }
    public string? Name { get; set; }
    public string Address { get; set; } = "";
    public string? Os { get; set; }
    public string? Tags { get; set; }
    public string? Notes { get; set; }
    public bool IsActive { get; set; }
    public DateTime CreatedUtc { get; set; }
    public string Display => string.IsNullOrWhiteSpace(Name) ? Address : $"{Name} ({Address})";
    public string Created => CreatedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
}

public sealed class LootRow
{
    public int Id { get; set; }
    public int TargetId { get; set; }
    public string? Type { get; set; }
    public string? Value { get; set; }
    public string? Note { get; set; }
    public DateTime CreatedUtc { get; set; }
    /// <summary>Populated only for cross-target search results (not persisted).</summary>
    public string? TargetAddress { get; set; }
}

public sealed class EvidenceRow
{
    public int Id { get; set; }
    public int TargetId { get; set; }
    public string? Caption { get; set; }
    public string? Path { get; set; }
    public DateTime CreatedUtc { get; set; }
}

/// <summary>Target/engagement workspaces: targets, per-target notes and loot.</summary>
public sealed class TargetRepository
{
    private readonly RangeForgeDb _db;
    public TargetRepository(RangeForgeDb db) => _db = db;

    public async Task EnsureAsync(CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(@"
            IF OBJECT_ID('dbo.Targets') IS NULL
            CREATE TABLE dbo.Targets (Id INT IDENTITY(1,1) PRIMARY KEY, Name NVARCHAR(150) NULL,
                Address NVARCHAR(255) NOT NULL, Os NVARCHAR(100) NULL, Tags NVARCHAR(300) NULL,
                Notes NVARCHAR(MAX) NULL, IsActive BIT NOT NULL DEFAULT 0,
                CreatedUtc DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME());
            IF OBJECT_ID('dbo.Loot') IS NULL
            CREATE TABLE dbo.Loot (Id INT IDENTITY(1,1) PRIMARY KEY, TargetId INT NOT NULL,
                Type NVARCHAR(50) NULL, Value NVARCHAR(1000) NULL, Note NVARCHAR(500) NULL,
                CreatedUtc DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME());
            IF OBJECT_ID('dbo.TargetEvidence') IS NULL
            CREATE TABLE dbo.TargetEvidence (Id INT IDENTITY(1,1) PRIMARY KEY, TargetId INT NOT NULL,
                Caption NVARCHAR(300) NULL, Path NVARCHAR(600) NULL,
                CreatedUtc DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME());", conn);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<List<TargetRow>> ListAsync(CancellationToken ct = default)
    {
        var list = new List<TargetRow>();
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT Id,Name,Address,Os,Tags,Notes,IsActive,CreatedUtc FROM dbo.Targets ORDER BY CreatedUtc DESC", conn);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new TargetRow
            {
                Id = r.GetInt32(0), Name = r.IsDBNull(1) ? null : r.GetString(1), Address = r.GetString(2),
                Os = r.IsDBNull(3) ? null : r.GetString(3), Tags = r.IsDBNull(4) ? null : r.GetString(4),
                Notes = r.IsDBNull(5) ? null : r.GetString(5), IsActive = r.GetBoolean(6), CreatedUtc = r.GetDateTime(7)
            });
        return list;
    }

    public async Task<TargetRow?> GetActiveAsync(CancellationToken ct = default)
        => (await ListAsync(ct)).FirstOrDefault(t => t.IsActive);

    public async Task<int> CreateAsync(string? name, string address, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand("INSERT dbo.Targets(Name,Address) OUTPUT INSERTED.Id VALUES(@n,@a)", conn);
        cmd.Parameters.AddWithValue("@n", (object?)name ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@a", address);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(ct));
    }

    public async Task SetActiveAsync(int id, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand("UPDATE dbo.Targets SET IsActive = CASE WHEN Id=@id THEN 1 ELSE 0 END", conn);
        cmd.Parameters.AddWithValue("@id", id);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task UpdateNotesAsync(int id, string notes, CancellationToken ct = default)
        => await Exec("UPDATE dbo.Targets SET Notes=@v WHERE Id=@id", id, ("@v", notes), ct);

    public async Task UpdateMetaAsync(int id, string? os, string? tags, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand("UPDATE dbo.Targets SET Os=@os, Tags=@tg WHERE Id=@id", conn);
        cmd.Parameters.AddWithValue("@id", id);
        cmd.Parameters.AddWithValue("@os", (object?)os ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@tg", (object?)tags ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task DeleteAsync(int id, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using (var l = new SqlCommand("DELETE dbo.Loot WHERE TargetId=@id", conn)) { l.Parameters.AddWithValue("@id", id); await l.ExecuteNonQueryAsync(ct); }
        await using var cmd = new SqlCommand("DELETE dbo.Targets WHERE Id=@id", conn);
        cmd.Parameters.AddWithValue("@id", id);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    // ---- loot ----
    public async Task<List<LootRow>> ListLootAsync(int targetId, CancellationToken ct = default)
    {
        var list = new List<LootRow>();
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT Id,TargetId,Type,Value,Note,CreatedUtc FROM dbo.Loot WHERE TargetId=@t ORDER BY Id DESC", conn);
        cmd.Parameters.AddWithValue("@t", targetId);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new LootRow { Id = r.GetInt32(0), TargetId = r.GetInt32(1),
                Type = r.IsDBNull(2) ? null : r.GetString(2), Value = r.IsDBNull(3) ? null : r.GetString(3),
                Note = r.IsDBNull(4) ? null : r.GetString(4), CreatedUtc = r.GetDateTime(5) });
        return list;
    }

    public async Task AddLootAsync(int targetId, string type, string value, string? note, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand("INSERT dbo.Loot(TargetId,Type,Value,Note) VALUES(@t,@ty,@v,@n)", conn);
        cmd.Parameters.AddWithValue("@t", targetId);
        cmd.Parameters.AddWithValue("@ty", type);
        cmd.Parameters.AddWithValue("@v", value);
        cmd.Parameters.AddWithValue("@n", (object?)note ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task DeleteLootAsync(int id, CancellationToken ct = default)
        => await Exec("DELETE dbo.Loot WHERE Id=@id", id, null, ct);

    /// <summary>Cross-target loot search: matches Type/Value/Note and returns loot with its target address.</summary>
    public async Task<List<LootRow>> SearchLootAsync(string term, CancellationToken ct = default)
    {
        var list = new List<LootRow>();
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(@"
            SELECT l.Id,l.TargetId,l.Type,l.Value,l.Note,l.CreatedUtc,t.Address,t.Name
            FROM dbo.Loot l JOIN dbo.Targets t ON t.Id=l.TargetId
            WHERE l.Type LIKE @q OR l.Value LIKE @q OR l.Note LIKE @q OR t.Address LIKE @q OR t.Name LIKE @q
            ORDER BY l.Id DESC", conn);
        cmd.Parameters.AddWithValue("@q", "%" + term + "%");
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new LootRow { Id = r.GetInt32(0), TargetId = r.GetInt32(1),
                Type = r.IsDBNull(2) ? null : r.GetString(2), Value = r.IsDBNull(3) ? null : r.GetString(3),
                Note = r.IsDBNull(4) ? null : r.GetString(4), CreatedUtc = r.GetDateTime(5),
                TargetAddress = r.IsDBNull(7) ? r.GetString(6) : $"{r.GetString(7)} ({r.GetString(6)})" });
        return list;
    }

    /// <summary>Full export of all targets with loot + evidence metadata (for engagement export/import).</summary>
    public async Task<List<TargetRow>> ListAllAsync(CancellationToken ct = default) => await ListAsync(ct);

    // ---- evidence ----
    public async Task AddEvidenceAsync(int targetId, string caption, string path, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand("INSERT dbo.TargetEvidence(TargetId,Caption,Path) VALUES(@t,@c,@p)", conn);
        cmd.Parameters.AddWithValue("@t", targetId);
        cmd.Parameters.AddWithValue("@c", (object?)caption ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@p", path);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<List<EvidenceRow>> ListEvidenceAsync(int targetId, CancellationToken ct = default)
    {
        var list = new List<EvidenceRow>();
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT Id,TargetId,Caption,Path,CreatedUtc FROM dbo.TargetEvidence WHERE TargetId=@t ORDER BY Id", conn);
        cmd.Parameters.AddWithValue("@t", targetId);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new EvidenceRow { Id = r.GetInt32(0), TargetId = r.GetInt32(1),
                Caption = r.IsDBNull(2) ? null : r.GetString(2), Path = r.IsDBNull(3) ? null : r.GetString(3), CreatedUtc = r.GetDateTime(4) });
        return list;
    }

    public async Task DeleteEvidenceAsync(int id, CancellationToken ct = default)
        => await Exec("DELETE dbo.TargetEvidence WHERE Id=@id", id, null, ct);

    private async Task Exec(string sql, int id, (string, object)? extra, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@id", id);
        if (extra is { } e) cmd.Parameters.AddWithValue(e.Item1, e.Item2);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
