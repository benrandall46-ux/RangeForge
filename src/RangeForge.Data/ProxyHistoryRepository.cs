using Microsoft.Data.SqlClient;

namespace RangeForge.Data;

/// <summary>Persists proxy-captured request/response summaries.</summary>
public sealed class ProxyHistoryRepository
{
    private readonly RangeForgeDb _db;
    public ProxyHistoryRepository(RangeForgeDb db) => _db = db;

    public async Task EnsureAsync(CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(@"
            IF OBJECT_ID('dbo.ProxyHistory') IS NULL
            CREATE TABLE dbo.ProxyHistory (
                Id BIGINT IDENTITY(1,1) PRIMARY KEY, Time DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
                Method NVARCHAR(10) NULL, Url NVARCHAR(2000) NULL, Host NVARCHAR(255) NULL,
                Https BIT NULL, Status INT NULL, Length BIGINT NULL, Ms BIGINT NULL);", conn);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task InsertAsync(string method, string url, string host, bool https, int status, long length, long ms, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(@"
            INSERT dbo.ProxyHistory(Method,Url,Host,Https,Status,Length,Ms)
            VALUES(@m,@u,@h,@s,@st,@l,@ms)", conn);
        cmd.Parameters.AddWithValue("@m", method);
        cmd.Parameters.AddWithValue("@u", url.Length > 2000 ? url[..2000] : url);
        cmd.Parameters.AddWithValue("@h", host);
        cmd.Parameters.AddWithValue("@s", https);
        cmd.Parameters.AddWithValue("@st", status);
        cmd.Parameters.AddWithValue("@l", length);
        cmd.Parameters.AddWithValue("@ms", ms);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
