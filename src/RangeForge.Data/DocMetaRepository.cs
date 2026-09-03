using Microsoft.Data.SqlClient;

namespace RangeForge.Data;

public sealed record DocMeta(string? GroupName, string Tags);

/// <summary>Stores user-assigned group + tags for indexed documents, keyed by file path.</summary>
public sealed class DocMetaRepository
{
    private readonly RangeForgeDb _db;
    public DocMetaRepository(RangeForgeDb db) => _db = db;

    public async Task EnsureAsync(CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(@"
            IF OBJECT_ID('dbo.DocMeta') IS NULL
            CREATE TABLE dbo.DocMeta (
                Path NVARCHAR(600) NOT NULL PRIMARY KEY,
                GroupName NVARCHAR(100) NULL,
                Tags NVARCHAR(MAX) NULL,
                UpdatedUtc DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME());", conn);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<Dictionary<string, DocMeta>> LoadAllAsync(CancellationToken ct = default)
    {
        var map = new Dictionary<string, DocMeta>(StringComparer.OrdinalIgnoreCase);
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT Path, GroupName, Tags FROM dbo.DocMeta", conn);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            map[r.GetString(0)] = new DocMeta(
                r.IsDBNull(1) ? null : r.GetString(1),
                r.IsDBNull(2) ? "" : r.GetString(2));
        return map;
    }

    public async Task UpsertAsync(string path, string? group, string tags, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(@"
            MERGE dbo.DocMeta AS t
            USING (SELECT @p AS Path) AS s ON t.Path = s.Path
            WHEN MATCHED THEN UPDATE SET GroupName=@g, Tags=@tg, UpdatedUtc=SYSUTCDATETIME()
            WHEN NOT MATCHED THEN INSERT(Path,GroupName,Tags) VALUES(@p,@g,@tg);", conn);
        cmd.Parameters.AddWithValue("@p", path);
        cmd.Parameters.AddWithValue("@g", (object?)group ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@tg", (object?)tags ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task DeleteAsync(string path, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand("DELETE dbo.DocMeta WHERE Path=@p", conn);
        cmd.Parameters.AddWithValue("@p", path);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task RenameAsync(string oldPath, string newPath, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand("UPDATE dbo.DocMeta SET Path=@n WHERE Path=@o", conn);
        cmd.Parameters.AddWithValue("@n", newPath);
        cmd.Parameters.AddWithValue("@o", oldPath);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
