using CentinelaCVE.Core;
using CentinelaCVE.Core.Versioning;
using CentinelaCVE.Infrastructure.Data;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CentinelaCVE.Infrastructure.Queries;

public sealed record SearchRequest(string? Text = null, string? Version = null, Severity? Severity = null,
    bool OnlyExploit = false, bool OnlyKev = false, int Page = 0, int PageSize = 50);

public sealed record SearchHit(CveId Id, string? Title, string Summary, Severity Severity, double? Score,
    double? Epss, bool IsKev, bool HasExploit, RangeMatch? VersionMatch);

/// <param name="Truncated">Only the highest-priority candidates were checked against the version.</param>
public sealed record SearchResult(IReadOnlyList<SearchHit> Hits, bool HasMore, bool Truncated);

public sealed record CveDetail(Cve Cve, CveId Id, IReadOnlyList<CvssScore> Scores, IReadOnlyList<AffectedRange> Ranges,
    IReadOnlyList<CveReference> References, KevEntry? Kev, EpssScore? Epss, IReadOnlyList<ExploitRef> Exploits,
    IReadOnlyList<DistroStatus> Distros, IReadOnlyList<Advisory> Advisories, NvdRecord? Nvd, IReadOnlyDictionary<string, SourceState> Sources);

public sealed record CatalogSummary(int Cves, int Kev, IReadOnlyDictionary<string, SourceState> Sources);

/// <summary>Reads the local catalog only, so everything here works offline. Call from a background thread.</summary>
public sealed class CatalogQueries(Database database)
{
    private const int MaxVersionCandidates = 5000;

    public async Task<SearchResult> SearchAsync(SearchRequest request, CancellationToken ct = default)
    {
        await using var connection = await database.OpenCatalogConnectionAsync(ct);
        var version = string.IsNullOrWhiteSpace(request.Version) ? null : request.Version.Trim();
        var terms = Terms(request.Text);
        if (version is null || terms.Count == 0)
        {
            var hits = await QueryAsync(connection, request, terms, request.PageSize + 1, request.Page * request.PageSize, ct);
            return new SearchResult([.. hits.Take(request.PageSize)], hits.Count > request.PageSize, false);
        }

        // Versions cannot be compared in SQL: check the highest-priority CVEs whose product name matches.
        var candidates = await QueryAsync(connection, request, terms, MaxVersionCandidates + 1, 0, ct, productsOnly: true);
        var truncated = candidates.Count > MaxVersionCandidates;
        if (truncated) candidates.RemoveAt(MaxVersionCandidates);
        var affected = new List<SearchHit>();
        var undetermined = new List<SearchHit>();
        foreach (var chunk in candidates.Chunk(500))
        {
            ct.ThrowIfCancellationRequested();
            var ranges = await RangesAsync(connection, [.. chunk.Select(c => c.Id.Key)], ct);
            foreach (var hit in chunk)
            {
                var match = RangeEvaluator.Evaluate(version, ranges[hit.Id.Key].Where(r => Names(r, terms)));
                // Outside is dropped; unreadable ranges stay visible, because "unknown" is not "safe".
                if (match == RangeMatch.Affected) affected.Add(hit with { VersionMatch = match });
                else if (match == RangeMatch.Undetermined) undetermined.Add(hit with { VersionMatch = match });
            }
        }

        var start = request.Page * request.PageSize;
        return new SearchResult([.. affected.Concat(undetermined).Skip(start).Take(request.PageSize)],
            affected.Count + undetermined.Count > start + request.PageSize, truncated);
    }

    private static async Task<List<SearchHit>> QueryAsync(SqliteConnection connection, SearchRequest request, List<string> terms, int limit, int offset, CancellationToken ct, bool productsOnly = false)
    {
        await using var command = connection.CreateCommand();
        var where = new List<string> { "c.IsRejected = 0" };
        var from = "Cve c";
        if (CveId.TryParse(request.Text, out var id))
        {
            where = ["c.Key = $key"];
            command.Parameters.AddWithValue("$key", id.Key);
        }
        else if (terms.Count > 0)
        {
            from = "CveFts f JOIN Cve c ON c.Key = f.rowid";
            where.Add("f.CveFts MATCH $match");
            // Quoted, so user input is always literal text and never FTS syntax.
            var match = string.Join(' ', terms.Select(t => $"\"{t.Replace("\"", "\"\"")}\"*"));
            command.Parameters.AddWithValue("$match", productsOnly ? $"Products : ({match})" : match);
        }
        else if (!string.IsNullOrWhiteSpace(request.Text))
        {
            return [];
        }

        if (request.Severity is { } severity)
        {
            where.Add("c.Severity = $severity");
            command.Parameters.AddWithValue("$severity", (int)severity);
        }

        const string exploit = "(c.HasExploitReference OR EXISTS (SELECT 1 FROM ExploitRef x WHERE x.CveKey = c.Key))";
        if (request.OnlyExploit) where.Add(exploit);
        if (request.OnlyKev) where.Add("k.CveKey IS NOT NULL");

        // The page is chosen on narrow columns first; the long text is read only for the rows shown.
        command.CommandText = $"""
            WITH page AS (
                SELECT c.Key AS Key, e.Score AS Epss, k.CveKey IS NOT NULL AS IsKev, c.BaseScore AS Base
                FROM {from}
                LEFT JOIN EpssScore e ON e.CveKey = c.Key
                LEFT JOIN KevEntry k ON k.CveKey = c.Key
                WHERE {string.Join(" AND ", where)}
                ORDER BY IsKev DESC, Epss DESC, Base DESC, c.Key DESC
                LIMIT $limit OFFSET $offset)
            SELECT c.Key, c.Title, substr(c.Description, 1, 240), c.Severity, c.BaseScore, p.Epss, p.IsKev, {exploit}
            FROM page p JOIN Cve c ON c.Key = p.Key
            ORDER BY p.IsKev DESC, p.Epss DESC, p.Base DESC, c.Key DESC
            """;
        command.Parameters.AddWithValue("$limit", limit);
        command.Parameters.AddWithValue("$offset", offset);

        var hits = new List<SearchHit>();
        await using var stop = ct.Register(static s => SQLitePCL.raw.sqlite3_interrupt(((SqliteConnection)s!).Handle), connection);
        try
        {
            await using var r = await command.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
            {
                hits.Add(new SearchHit(CveId.FromKey(r.GetInt64(0)), r.IsDBNull(1) ? null : r.GetString(1), r.GetString(2),
                    (Severity)r.GetInt32(3), r.IsDBNull(4) ? null : r.GetDouble(4), r.IsDBNull(5) ? null : r.GetDouble(5),
                    r.GetBoolean(6), r.GetBoolean(7), null));
            }
        }
        catch (SqliteException) when (ct.IsCancellationRequested)
        {
            throw new OperationCanceledException(ct);
        }

        return hits;
    }

    private static async Task<ILookup<long, VersionRange>> RangesAsync(SqliteConnection connection, long[] keys, CancellationToken ct)
    {
        var rows = new List<(long, VersionRange)>();
        if (keys.Length > 0)
        {
            await using var command = connection.CreateCommand();
            command.CommandText = $"SELECT CveKey,Vendor,Product,Package,VersionType,Introduced,Fixed,LastAffected,Status,DefaultStatus FROM AffectedRange WHERE CveKey IN ({string.Join(',', keys)})";
            await using var r = await command.ExecuteReaderAsync(ct);
            string? S(int i) => r.IsDBNull(i) ? null : r.GetString(i);
            while (await r.ReadAsync(ct))
                rows.Add((r.GetInt64(0), new VersionRange(S(1), S(2), S(3), S(4), S(5), S(6), S(7), (AffectedStatus)r.GetInt32(8), (AffectedStatus)r.GetInt32(9))));
        }

        return rows.ToLookup(x => x.Item1, x => x.Item2);
    }

    private static bool Names(VersionRange r, List<string> terms)
    {
        var name = $"{r.Vendor} {r.Product} {r.Package}";
        return terms.All(t => name.Contains(t, StringComparison.OrdinalIgnoreCase));
    }

    private static List<string> Terms(string? text) =>
        [.. (text ?? "").Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Where(t => t.Any(char.IsLetterOrDigit)).Take(8)];

    public async Task<CveDetail?> GetDetailAsync(CveId id, CancellationToken ct = default)
    {
        await using var db = database.OpenCatalog();
        var key = id.Key;
        if (await db.Cves.AsNoTracking().FirstOrDefaultAsync(c => c.Key == key, ct) is not { } cve) return null;
        return new CveDetail(cve, id,
            await db.CvssScores.AsNoTracking().Where(x => x.CveKey == key).OrderBy(x => x.Id).ToListAsync(ct),
            await db.AffectedRanges.AsNoTracking().Where(x => x.CveKey == key).OrderBy(x => x.Id).ToListAsync(ct),
            await db.References.AsNoTracking().Where(x => x.CveKey == key).OrderByDescending(x => x.IsExploit).ThenBy(x => x.Id).ToListAsync(ct),
            await db.Kev.AsNoTracking().FirstOrDefaultAsync(x => x.CveKey == key, ct),
            await db.Epss.AsNoTracking().FirstOrDefaultAsync(x => x.CveKey == key, ct),
            await db.Exploits.AsNoTracking().Where(x => x.CveKey == key).ToListAsync(ct),
            await db.DistroStatuses.AsNoTracking().Where(x => x.CveKey == key).OrderBy(x => x.Distro).ThenBy(x => x.Release).ThenBy(x => x.Package).ToListAsync(ct),
            await (from a in db.Advisories join c in db.AdvisoryCves on a.Id equals c.AdvisoryId where c.CveKey == key orderby a.Name select a).AsNoTracking().ToListAsync(ct),
            await db.NvdRecords.AsNoTracking().FirstOrDefaultAsync(x => x.CveKey == key, ct),
            await db.Sources.AsNoTracking().ToDictionaryAsync(x => x.Source, ct));
    }

    public async Task<CatalogSummary> GetSummaryAsync(CancellationToken ct = default)
    {
        await using var db = database.OpenCatalog();
        return new CatalogSummary(await db.Cves.CountAsync(c => !c.IsRejected, ct), await db.Kev.CountAsync(ct),
            await db.Sources.AsNoTracking().ToDictionaryAsync(x => x.Source, ct));
    }
}
