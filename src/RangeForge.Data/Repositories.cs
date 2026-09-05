using Microsoft.Data.SqlClient;
using RangeForge.Core.Models;
using RangeForge.Core.Scope;

namespace RangeForge.Data;

/// <summary>Loads/saves scope profiles + entries.</summary>
public sealed class ScopeRepository
{
    private readonly RangeForgeDb _db;
    public ScopeRepository(RangeForgeDb db) => _db = db;

    public async Task<List<ScopeProfile>> GetAllAsync(CancellationToken ct = default)
    {
        var profiles = new Dictionary<int, ScopeProfile>();
        await using var conn = await _db.OpenAsync(ct);

        await using (var cmd = new SqlCommand("SELECT Id,Name,IsActive FROM dbo.ScopeProfiles ORDER BY Name", conn))
        await using (var r = await cmd.ExecuteReaderAsync(ct))
            while (await r.ReadAsync(ct))
            {
                var p = new ScopeProfile { Id = r.GetInt32(0), Name = r.GetString(1), IsActive = r.GetBoolean(2) };
                profiles[p.Id] = p;
            }

        await using (var cmd = new SqlCommand("SELECT Id,ProfileId,EntryType,Value,Note FROM dbo.ScopeEntries", conn))
        await using (var r = await cmd.ExecuteReaderAsync(ct))
            while (await r.ReadAsync(ct))
            {
                var pid = r.GetInt32(1);
                if (profiles.TryGetValue(pid, out var p))
                    p.Entries.Add(new ScopeEntry
                    {
                        Id = r.GetInt32(0),
                        EntryType = r.GetString(2),
                        Value = r.GetString(3),
                        Note = r.IsDBNull(4) ? null : r.GetString(4)
                    });
            }
        return profiles.Values.ToList();
    }

    public async Task<ScopeProfile?> GetActiveAsync(CancellationToken ct = default)
        => (await GetAllAsync(ct)).FirstOrDefault(p => p.IsActive);

    public async Task SetActiveAsync(int profileId, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(
            "UPDATE dbo.ScopeProfiles SET IsActive = CASE WHEN Id=@id THEN 1 ELSE 0 END", conn);
        cmd.Parameters.AddWithValue("@id", profileId);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task AddEntryAsync(int profileId, string type, string value, string? note, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(
            "INSERT dbo.ScopeEntries(ProfileId,EntryType,Value,Note) VALUES(@p,@t,@v,@n)", conn);
        cmd.Parameters.AddWithValue("@p", profileId);
        cmd.Parameters.AddWithValue("@t", type);
        cmd.Parameters.AddWithValue("@v", value);
        cmd.Parameters.AddWithValue("@n", (object?)note ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task RemoveEntryAsync(int entryId, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand("DELETE dbo.ScopeEntries WHERE Id=@id", conn);
        cmd.Parameters.AddWithValue("@id", entryId);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}

/// <summary>Persists jobs and their findings.</summary>
public sealed class JobRepository
{
    private readonly RangeForgeDb _db;
    public JobRepository(RangeForgeDb db) => _db = db;

    public async Task<long> CreateAsync(string toolId, string executor, string? scope, string? target,
        string? paramsJson, string? commandLine, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(@"
            INSERT dbo.Jobs(ToolId,ExecutorName,ScopeProfile,Target,ParamsJson,CommandLine,Status,StartedUtc)
            OUTPUT INSERTED.Id
            VALUES(@t,@e,@s,@tg,@p,@c,'running',SYSUTCDATETIME())", conn);
        cmd.Parameters.AddWithValue("@t", toolId);
        cmd.Parameters.AddWithValue("@e", executor);
        cmd.Parameters.AddWithValue("@s", (object?)scope ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@tg", (object?)target ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@p", (object?)paramsJson ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@c", (object?)commandLine ?? DBNull.Value);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync(ct));
    }

    public async Task CompleteAsync(ToolRun run, string status, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        await using (var cmd = new SqlCommand(@"
            UPDATE dbo.Jobs SET Status=@st, ExitCode=@ec, FinishedUtc=SYSUTCDATETIME(),
                   StdOut=@o, StdErr=@e, Error=@err, CommandLine=COALESCE(@cmd,CommandLine)
            WHERE Id=@id", conn))
        {
            cmd.Parameters.AddWithValue("@st", status);
            cmd.Parameters.AddWithValue("@ec", run.ExitCode);
            cmd.Parameters.AddWithValue("@o", (object?)run.StdOut ?? DBNull.Value);
            cmd.Parameters.AddWithValue("@e", (object?)run.StdErr ?? DBNull.Value);
            cmd.Parameters.AddWithValue("@err", (object?)run.Error ?? DBNull.Value);
            cmd.Parameters.AddWithValue("@cmd", (object?)run.CommandLine ?? DBNull.Value);
            cmd.Parameters.AddWithValue("@id", run.JobId);
            await cmd.ExecuteNonQueryAsync(ct);
        }

        foreach (var f in run.Findings)
        {
            await using var cmd = new SqlCommand(@"
                INSERT dbo.Findings(JobId,Title,Severity,Category,Target,Source,Cvss,Request,Response,ReproSteps,Description)
                VALUES(@j,@t,@sev,@cat,@tg,@src,@cvss,@req,@resp,@repro,@desc)", conn);
            cmd.Parameters.AddWithValue("@j", run.JobId);
            cmd.Parameters.AddWithValue("@t", f.Title);
            cmd.Parameters.AddWithValue("@sev", f.Severity.ToString());
            cmd.Parameters.AddWithValue("@cat", (object?)f.Category ?? DBNull.Value);
            cmd.Parameters.AddWithValue("@tg", (object?)f.Target ?? DBNull.Value);
            cmd.Parameters.AddWithValue("@src", (object?)f.Source ?? DBNull.Value);
            cmd.Parameters.AddWithValue("@cvss", (object?)f.Cvss ?? DBNull.Value);
            cmd.Parameters.AddWithValue("@req", (object?)f.Request ?? DBNull.Value);
            cmd.Parameters.AddWithValue("@resp", (object?)f.Response ?? DBNull.Value);
            cmd.Parameters.AddWithValue("@repro", (object?)f.ReproSteps ?? DBNull.Value);
            cmd.Parameters.AddWithValue("@desc", (object?)f.Description ?? DBNull.Value);
            await cmd.ExecuteNonQueryAsync(ct);
        }
    }

    public async Task DeleteAsync(long jobId, CancellationToken ct = default)
    {
        await using var conn = await _db.OpenAsync(ct);
        // remove findings first (FK), then the job
        await using (var f = new SqlCommand("DELETE dbo.Findings WHERE JobId=@id", conn)) { f.Parameters.AddWithValue("@id", jobId); await f.ExecuteNonQueryAsync(ct); }
        await using var cmd = new SqlCommand("DELETE dbo.Jobs WHERE Id=@id", conn);
        cmd.Parameters.AddWithValue("@id", jobId);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<Dictionary<string, int>> GetSeverityCountsAsync(CancellationToken ct = default)
    {
        var d = new Dictionary<string, int>();
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT Severity, COUNT(*) FROM dbo.Findings GROUP BY Severity", conn);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) d[r.GetString(0)] = r.GetInt32(1);
        return d;
    }

    public async Task<List<JobRow>> ListRecentAsync(int limit = 200, CancellationToken ct = default)
    {
        var list = new List<JobRow>();
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(@"
            SELECT TOP (@n) j.Id, j.ToolId, j.ExecutorName, j.ScopeProfile, j.Target, j.Status,
                   j.StartedUtc, j.FinishedUtc, (SELECT COUNT(*) FROM dbo.Findings f WHERE f.JobId=j.Id) AS Findings
            FROM dbo.Jobs j ORDER BY j.Id DESC", conn);
        cmd.Parameters.AddWithValue("@n", limit);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new JobRow
            {
                Id = r.GetInt64(0), ToolId = r.GetString(1),
                Executor = r.IsDBNull(2) ? "" : r.GetString(2),
                ScopeProfile = r.IsDBNull(3) ? null : r.GetString(3),
                Target = r.IsDBNull(4) ? null : r.GetString(4),
                Status = r.IsDBNull(5) ? "" : r.GetString(5),
                StartedUtc = r.IsDBNull(6) ? null : r.GetDateTime(6),
                FinishedUtc = r.IsDBNull(7) ? null : r.GetDateTime(7),
                Findings = r.GetInt32(8)
            });
        return list;
    }

    /// <summary>All findings whose target matches the given address (host, host:port, host/path).</summary>
    public async Task<List<Finding>> GetFindingsByTargetAsync(string address, CancellationToken ct = default)
    {
        var result = new List<Finding>();
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(
            "SELECT JobId,Title,Severity,Category,Target,Source,Cvss,Request,Response,ReproSteps,Description FROM dbo.Findings " +
            "WHERE Target = @a OR Target LIKE @a + ':%' OR Target LIKE @a + '/%' OR Target LIKE '%://' + @a + '%' ORDER BY Id", conn);
        cmd.Parameters.AddWithValue("@a", address);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            result.Add(new Finding
            {
                JobId = r.GetInt64(0), Title = r.GetString(1),
                Severity = Enum.TryParse<Severity>(r.GetString(2), out var s) ? s : Severity.Info,
                Category = r.IsDBNull(3) ? null : r.GetString(3), Target = r.IsDBNull(4) ? null : r.GetString(4),
                Source = r.IsDBNull(5) ? null : r.GetString(5), Cvss = r.IsDBNull(6) ? null : (double)r.GetDecimal(6),
                Request = r.IsDBNull(7) ? null : r.GetString(7), Response = r.IsDBNull(8) ? null : r.GetString(8),
                ReproSteps = r.IsDBNull(9) ? null : r.GetString(9), Description = r.IsDBNull(10) ? null : r.GetString(10),
            });
        return result;
    }

    public async Task<List<Finding>> GetFindingsAsync(IEnumerable<long> jobIds, CancellationToken ct = default)
    {
        var ids = jobIds.ToList();
        var result = new List<Finding>();
        if (ids.Count == 0) return result;
        var inClause = string.Join(",", ids.Select((_, i) => "@i" + i));
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(
            $"SELECT JobId,Title,Severity,Category,Target,Source,Cvss,Request,Response,ReproSteps,Description FROM dbo.Findings WHERE JobId IN ({inClause}) ORDER BY Id", conn);
        for (int i = 0; i < ids.Count; i++) cmd.Parameters.AddWithValue("@i" + i, ids[i]);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            result.Add(new Finding
            {
                JobId = r.GetInt64(0), Title = r.GetString(1),
                Severity = Enum.TryParse<Severity>(r.GetString(2), out var s) ? s : Severity.Info,
                Category = r.IsDBNull(3) ? null : r.GetString(3),
                Target = r.IsDBNull(4) ? null : r.GetString(4),
                Source = r.IsDBNull(5) ? null : r.GetString(5),
                Cvss = r.IsDBNull(6) ? null : (double)r.GetDecimal(6),
                Request = r.IsDBNull(7) ? null : r.GetString(7),
                Response = r.IsDBNull(8) ? null : r.GetString(8),
                ReproSteps = r.IsDBNull(9) ? null : r.GetString(9),
                Description = r.IsDBNull(10) ? null : r.GetString(10),
            });
        return result;
    }

    /// <summary>All OSINT findings across jobs (Category begins with "OSINT"), newest first — feeds the entity graph / GeoIP map.</summary>
    public async Task<List<Finding>> GetOsintFindingsAsync(int limit = 5000, CancellationToken ct = default)
    {
        var result = new List<Finding>();
        await using var conn = await _db.OpenAsync(ct);
        await using var cmd = new SqlCommand(
            "SELECT TOP (@n) JobId,Title,Severity,Category,Target,Source,Cvss,Request,Response,ReproSteps,Description " +
            "FROM dbo.Findings WHERE Category LIKE 'OSINT%' ORDER BY Id DESC", conn);
        cmd.Parameters.AddWithValue("@n", limit);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            result.Add(new Finding
            {
                JobId = r.GetInt64(0), Title = r.GetString(1),
                Severity = Enum.TryParse<Severity>(r.GetString(2), out var s) ? s : Severity.Info,
                Category = r.IsDBNull(3) ? null : r.GetString(3),
                Target = r.IsDBNull(4) ? null : r.GetString(4),
                Source = r.IsDBNull(5) ? null : r.GetString(5),
                Cvss = r.IsDBNull(6) ? null : (double)r.GetDecimal(6),
                Request = r.IsDBNull(7) ? null : r.GetString(7),
                Response = r.IsDBNull(8) ? null : r.GetString(8),
                ReproSteps = r.IsDBNull(9) ? null : r.GetString(9),
                Description = r.IsDBNull(10) ? null : r.GetString(10),
            });
        return result;
    }
}

public sealed class JobRow
{
    public long Id { get; init; }
    public string ToolId { get; init; } = "";
    public string Executor { get; init; } = "";
    public string? ScopeProfile { get; init; }
    public string? Target { get; init; }
    public string Status { get; init; } = "";
    public DateTime? StartedUtc { get; init; }
    public DateTime? FinishedUtc { get; init; }
    public int Findings { get; init; }
    public string Started => StartedUtc?.ToLocalTime().ToString("yyyy-MM-dd HH:mm") ?? "";
}
