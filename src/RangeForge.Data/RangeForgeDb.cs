using Microsoft.Data.SqlClient;

namespace RangeForge.Data;

/// <summary>Thin connection factory + schema bootstrap for the RangeForge DB.</summary>
public sealed class RangeForgeDb
{
    private readonly string _connectionString;
    public RangeForgeDb(string connectionString) => _connectionString = connectionString;

    public SqlConnection Open()
    {
        var c = new SqlConnection(_connectionString);
        c.Open();
        return c;
    }

    public async Task<SqlConnection> OpenAsync(CancellationToken ct = default)
    {
        var c = new SqlConnection(_connectionString);
        await c.OpenAsync(ct);
        return c;
    }

    /// <summary>Run the schema.sql script (split on GO batches). Idempotent.</summary>
    public async Task InitializeAsync(string schemaSqlPath, CancellationToken ct = default)
    {
        var sql = await File.ReadAllTextAsync(schemaSqlPath, ct);
        var batches = sql.Split(new[] { "\nGO", "\r\nGO" }, StringSplitOptions.None);

        // Schema creates the DB itself, so connect to master first if needed.
        await using var conn = await OpenAsync(ct);
        foreach (var batch in batches)
        {
            var text = batch.Trim();
            if (text.Length == 0) continue;
            await using var cmd = new SqlCommand(text, conn) { CommandTimeout = 120 };
            await cmd.ExecuteNonQueryAsync(ct);
        }
    }

    public async Task<bool> TestAsync(CancellationToken ct = default)
    {
        try { await using var c = await OpenAsync(ct); return c.State == System.Data.ConnectionState.Open; }
        catch { return false; }
    }
}
