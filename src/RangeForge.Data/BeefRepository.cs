using Microsoft.Data.SqlClient;

namespace RangeForge.Data;

/// <summary>Persists BeEF hooked-browser sessions and command results.</summary>
public sealed class BeefRepository
{
    private readonly RangeForgeDb _db;
    public BeefRepository(RangeForgeDb db) => _db = db;

    public async Task EnsureAsync(CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(@"
            IF OBJECT_ID('dbo.BeefSessions') IS NULL
            CREATE TABLE dbo.BeefSessions (Id NVARCHAR(32) NOT NULL PRIMARY KEY, Ip NVARCHAR(64) NULL,
                UserAgent NVARCHAR(500) NULL, Platform NVARCHAR(100) NULL, Url NVARCHAR(2000) NULL,
                DetailsJson NVARCHAR(MAX) NULL, FirstSeen DATETIME2 NULL, LastSeen DATETIME2 NULL);
            IF OBJECT_ID('dbo.BeefResults') IS NULL
            CREATE TABLE dbo.BeefResults (Id BIGINT IDENTITY(1,1) PRIMARY KEY, SessionId NVARCHAR(32) NULL,
                Module NVARCHAR(100) NULL, Result NVARCHAR(MAX) NULL,
                CreatedUtc DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME());", conn);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task UpsertSessionAsync(string id, string ip, string ua, string platform, string url,
        string detailsJson, DateTime firstSeen, DateTime lastSeen, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(@"
            MERGE dbo.BeefSessions AS t USING (SELECT @id AS Id) AS s ON t.Id=s.Id
            WHEN MATCHED THEN UPDATE SET Ip=@ip,UserAgent=@ua,Platform=@pf,Url=@u,DetailsJson=@d,LastSeen=@ls
            WHEN NOT MATCHED THEN INSERT(Id,Ip,UserAgent,Platform,Url,DetailsJson,FirstSeen,LastSeen)
                 VALUES(@id,@ip,@ua,@pf,@u,@d,@fs,@ls);", conn);
        cmd.Parameters.AddWithValue("@id", id);
        cmd.Parameters.AddWithValue("@ip", (object?)ip ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@ua", (object?)ua ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@pf", (object?)platform ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@u", (object?)url ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@d", (object?)detailsJson ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@fs", firstSeen);
        cmd.Parameters.AddWithValue("@ls", lastSeen);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task InsertResultAsync(string sessionId, string module, string result, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand("INSERT dbo.BeefResults(SessionId,Module,Result) VALUES(@s,@m,@r)", conn);
        cmd.Parameters.AddWithValue("@s", sessionId);
        cmd.Parameters.AddWithValue("@m", module);
        cmd.Parameters.AddWithValue("@r", (object?)result ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
