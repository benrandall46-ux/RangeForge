using Microsoft.Data.SqlClient;

namespace RangeForge.Data;

public sealed class WordlistRow
{
    public int Id { get; init; }
    public string Name { get; init; } = "";
    public string? Source { get; init; }
    public int? LineCount { get; init; }
    public long? SizeBytes { get; init; }
    public DateTime CreatedUtc { get; init; }
}

/// <summary>Stores wordlists in SQL so they can be reused and pushed to hosts.</summary>
public sealed class WordlistRepository
{
    private readonly RangeForgeDb _db;
    public WordlistRepository(RangeForgeDb db) => _db = db;

    public async Task EnsureAsync(CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(@"
            IF OBJECT_ID('dbo.Wordlists') IS NULL
            CREATE TABLE dbo.Wordlists (
                Id INT IDENTITY(1,1) PRIMARY KEY,
                Name NVARCHAR(200) NOT NULL UNIQUE,
                Source NVARCHAR(600) NULL,
                LineCount INT NULL,
                SizeBytes BIGINT NULL,
                Content NVARCHAR(MAX) NULL,
                CreatedUtc DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME());", conn);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<List<WordlistRow>> ListAsync(CancellationToken ct = default)
    {
        var list = new List<WordlistRow>();
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(
            "SELECT Id,Name,Source,LineCount,SizeBytes,CreatedUtc FROM dbo.Wordlists ORDER BY Name", conn);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new WordlistRow
            {
                Id = r.GetInt32(0), Name = r.GetString(1),
                Source = r.IsDBNull(2) ? null : r.GetString(2),
                LineCount = r.IsDBNull(3) ? null : r.GetInt32(3),
                SizeBytes = r.IsDBNull(4) ? null : r.GetInt64(4),
                CreatedUtc = r.GetDateTime(5)
            });
        return list;
    }

    public async Task<int> ImportAsync(string name, string? source, string content, CancellationToken ct = default)
    {
        var lineCount = content.Count(c => c == '\n') + 1;
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(@"
            INSERT dbo.Wordlists(Name,Source,LineCount,SizeBytes,Content)
            OUTPUT INSERTED.Id VALUES(@n,@s,@lc,@sz,@c)", conn);
        cmd.Parameters.AddWithValue("@n", name);
        cmd.Parameters.AddWithValue("@s", (object?)source ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@lc", lineCount);
        cmd.Parameters.AddWithValue("@sz", (long)content.Length);
        cmd.Parameters.AddWithValue("@c", content);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(ct));
    }

    public async Task<string?> GetContentByNameAsync(string name, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT Content FROM dbo.Wordlists WHERE Name=@n", conn);
        cmd.Parameters.AddWithValue("@n", name);
        return await cmd.ExecuteScalarAsync(ct) as string;
    }

    public async Task<string?> GetContentAsync(int id, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT Content FROM dbo.Wordlists WHERE Id=@id", conn);
        cmd.Parameters.AddWithValue("@id", id);
        var o = await cmd.ExecuteScalarAsync(ct);
        return o as string;
    }

    public async Task DeleteAsync(int id, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand("DELETE dbo.Wordlists WHERE Id=@id", conn);
        cmd.Parameters.AddWithValue("@id", id);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
