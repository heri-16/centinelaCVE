using System.Collections.Concurrent;
using System.Globalization;
using System.IO.Compression;
using System.Text.Json;
using System.Text.RegularExpressions;
using CentinelaCVE.Core;
using CentinelaCVE.Infrastructure.Data;
using Microsoft.Data.Sqlite;

namespace CentinelaCVE.Infrastructure.Sources;

public sealed record OsvRange(string Ecosystem, string Package, string? Introduced, string? Fixed, string? LastAffected, string? Pocket);
public sealed record OsvRecord(string Id, string? Title, DateTime? PublishedAt, bool Withdrawn, IReadOnlyList<CveId> Cves, IReadOnlyList<OsvRange> Ranges);

public static partial class OsvParser
{
    // Extended streams (EUS, AUS…) ship their own fixes; the engine needs to tell them apart from the main one.
    [GeneratedRegex(@"^Red Hat:(?:enterprise_linux|rhel)(?:_(?<stream>eus|e4s|aus|tus|els|eus_long_life))?:(?<major>\d+)", RegexOptions.CultureInvariant, 250)]
    private static partial Regex RedHatEcosystem();

    public static OsvRecord? Parse(ReadOnlyMemory<byte> json, string database)
    {
        using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 64 });
        var root = doc.RootElement;
        if (Text(root, "id") is not { Length: < 100 } id) return null;
        var cves = new[] { "aliases", "upstream" }
            .SelectMany(n => Items(root, n)).Select(e => e.ValueKind == JsonValueKind.String ? e.GetString() : null).Append(id)
            .Select(a => CveId.TryParse(a, out var c) ? c : (CveId?)null).OfType<CveId>().Distinct().ToList();

        var ranges = new HashSet<OsvRange>();
        foreach (var affected in Items(root, "affected"))
        {
            if (!affected.TryGetProperty("package", out var package) || Text(package, "name") is not { } name || Text(package, "ecosystem") is not { } ecosystem) continue;
            string? pocket = null;
            if (database == "Red Hat")
            {
                var m = RedHatEcosystem().Match(ecosystem);
                if (!m.Success || name.EndsWith("-debuginfo", StringComparison.Ordinal) || name.EndsWith("-debugsource", StringComparison.Ordinal)) continue;
                pocket = m.Groups["stream"].Success ? m.Groups["stream"].Value : null;
                ecosystem = "Red Hat:" + m.Groups["major"].Value;
            }
            else if (ecosystem != database)
            {
                continue; // The same advisory may cover other ecosystems; those arrive with their own database.
            }

            name = NormalizeName(ecosystem, name);
            var readable = false;
            foreach (var range in Items(affected, "ranges").Where(r => Text(r, "type") is "ECOSYSTEM" or "SEMVER"))
            {
                string? introduced = null;
                foreach (var e in Items(range, "events"))
                {
                    if (Text(e, "introduced") is { } i)
                    {
                        if (introduced is not null) Add(introduced, null, "*");
                        introduced = i;
                    }
                    else if (Text(e, "fixed") is { } f) { Add(introduced ?? "0", f, null); introduced = null; }
                    else if (Text(e, "last_affected") is { } l) { Add(introduced ?? "0", null, l); introduced = null; }
                }

                if (introduced is not null) Add(introduced, null, "*");
            }

            // Only a list of versions: each one is affected, and the list may be incomplete, so an unreadable row keeps the doubt.
            if (!readable)
            {
                foreach (var v in Items(affected, "versions"))
                    if (v is { ValueKind: JsonValueKind.String } && v.GetString() is { Length: > 0 and < 200 } s) ranges.Add(new(ecosystem, name, s, null, s, pocket));
                ranges.Add(new(ecosystem, name, null, null, null, pocket));
            }

            void Add(string from, string? before, string? last)
            {
                readable = true;
                ranges.Add(new(ecosystem, name, from, before, last, pocket));
            }
        }

        DateTime? published = DateTime.TryParse(Text(root, "published"), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var d) ? d : null;
        return new OsvRecord(id, Text(root, "summary"), published, root.TryGetProperty("withdrawn", out _), cves, [.. ranges]);
    }

    /// <summary>Package names are compared as each registry does.</summary>
    public static string NormalizeName(string ecosystem, string name) => ecosystem switch
    {
        "PyPI" => PyPiSeparators().Replace(name.Trim(), "-").ToLowerInvariant(), // PEP 503
        "NuGet" or "Packagist" => name.Trim().ToLowerInvariant(),
        _ => name.Trim(),
    };

    [GeneratedRegex("[-_.]+", RegexOptions.CultureInvariant, 250)]
    private static partial Regex PyPiSeparators();

    private static IEnumerable<JsonElement> Items(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.Array ? p.EnumerateArray() : [];

    private static string? Text(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String && p.GetString() is { Length: > 0 } s
            ? s.Length > 512 ? s[..512] : s : null;
}

/// <summary>
/// One OSV.dev database. GitHub Advisories for each ecosystem arrive here too.
/// First run: the whole zip. Later: the list of changes, record by record when few.
/// </summary>
public sealed class OsvSource(HttpFetcher http, AppPaths paths, string database) : ISource
{
    private const string Bucket = "https://osv-vulnerabilities.storage.googleapis.com";
    private const int MaxSingleRecords = 200;
    private const long MaxRecordBytes = 64_000_000;

    private string Folder => $"{Bucket}/{Uri.EscapeDataString(database)}";

    public string Id => "osv:" + database;

    public async Task SyncAsync(SqliteConnection catalog, SourceState state, IProgress<SyncProgress>? progress, CancellationToken ct)
    {
        progress?.Report(new(Id, SyncStage.Checking));
        var changes = await ReadChangesAsync(state.Cursor, ct);
        if (state.Cursor is not null && changes.Ids is { Count: 0 }) return;

        if (changes.Ids is null)
        {
            var file = Path.Combine(paths.Downloads, $"osv-{Uri.EscapeDataString(database)}.zip");
            // The zip changes at any time under the same address, so a partial copy cannot be continued.
            File.Delete(file + ".part");
            File.Delete(file);
            await http.DownloadAsync(Folder + "/all.zip", file, 2_000_000_000,
                new InlineProgress<(long Done, long? Total)>(p => progress?.Report(new(Id, SyncStage.Downloading, p.Total > 0 ? (double)p.Done / p.Total : null))), ct);
            try { await ImportArchiveAsync(catalog, file, progress, ct); }
            finally { File.Delete(file); }
        }
        else
        {
            var records = new ConcurrentBag<OsvRecord>();
            var done = 0;
            await Parallel.ForEachAsync(changes.Ids, new ParallelOptions { MaxDegreeOfParallelism = 6, CancellationToken = ct }, async (id, token) =>
            {
                var data = await http.GetAsync($"{Folder}/{Uri.EscapeDataString(id)}.json", MaxRecordBytes, null, token);
                if (OsvParser.Parse(data!.Content, database) is { } r && r.Id == id) records.Add(r);
                progress?.Report(new(Id, SyncStage.Downloading, (double)Interlocked.Increment(ref done) / changes.Ids.Count, done));
            });
            await Task.Run(() => OsvTables.Write(catalog, database, records, false), ct);
        }

        if (changes.Newest is null) return;
        state.Cursor = changes.Newest;
        state.DataDate = DateTime.Parse(changes.Newest, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal);
    }

    /// <summary>Newest first, "time,id". Ids is null when the whole database is needed.</summary>
    private async Task<(string? Newest, List<string>? Ids)> ReadChangesAsync(string? cursor, CancellationToken ct)
    {
        using var reader = new StreamReader(await http.OpenAsync(Folder + "/modified_id.csv", ct));
        string? newest = null;
        var ids = new List<string>();
        while (await reader.ReadLineAsync(ct) is { } line)
        {
            var comma = line.IndexOf(',');
            if (comma <= 0 || !DateTimeOffset.TryParse(line.AsSpan(0, comma), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time)) continue;
            newest ??= line[..comma];
            if (cursor is null) return (newest, null);
            if (time <= DateTimeOffset.Parse(cursor, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal)) break;
            var id = line[(comma + 1)..].Trim();
            if (IsSkipped(id)) continue;
            ids.Add(id);
            if (ids.Count > MaxSingleRecords) return (newest, null);
        }

        return newest is null ? throw new InvalidDataException("Empty OSV change list") : (newest, ids);
    }

    /// <summary>Malicious packages are not vulnerabilities of a version and would multiply the size of npm.</summary>
    private static bool IsSkipped(string id) => id.StartsWith("MAL-", StringComparison.Ordinal);

    public Task ImportArchiveAsync(SqliteConnection catalog, string file, IProgress<SyncProgress>? progress, CancellationToken ct) => Task.Run(() =>
    {
        using var zip = ZipFile.OpenRead(file);
        var entries = zip.Entries.Where(e => e.Name.EndsWith(".json", StringComparison.Ordinal) && !IsSkipped(e.Name)).ToList();
        var failures = 0;
        var count = OsvTables.Write(catalog, database, Records(), true);
        if (count == 0 || failures > Math.Max(5, entries.Count / 100)) throw new InvalidDataException($"{failures} unreadable OSV records");

        // Reads in order and parses in parallel, a block at a time, so memory stays bounded.
        IEnumerable<OsvRecord> Records()
        {
            var done = 0;
            foreach (var block in entries.Chunk(500))
            {
                ct.ThrowIfCancellationRequested();
                var raw = new List<byte[]>(block.Length);
                foreach (var entry in block)
                {
                    if (entry.Length > MaxRecordBytes) { failures++; continue; }
                    var bytes = new byte[entry.Length];
                    using var s = entry.Open();
                    s.ReadExactly(bytes);
                    raw.Add(bytes);
                }

                foreach (var r in raw.AsParallel().WithDegreeOfParallelism(Math.Clamp(Environment.ProcessorCount - 1, 1, 6)).Select(TryParse).ToList())
                {
                    if (r is null) failures++;
                    else yield return r;
                }

                done += block.Length;
                progress?.Report(new(Id, SyncStage.Importing, (double)done / entries.Count, done));
            }
        }

        OsvRecord? TryParse(byte[] bytes)
        {
            try { return OsvParser.Parse(bytes, database); }
            catch (JsonException) { return null; }
        }
    }, ct);

    private sealed class InlineProgress<T>(Action<T> report) : IProgress<T>
    {
        public void Report(T value) => report(value);
    }
}

public static class OsvTables
{
    /// <summary>One transaction, so a failed or cancelled import leaves the previous data untouched.</summary>
    public static int Write(SqliteConnection catalog, string database, IEnumerable<OsvRecord> records, bool replaceAll)
    {
        using var tx = catalog.BeginTransaction();
        if (replaceAll) Delete("(SELECT Id FROM Advisory WHERE Database=$db)", null);

        using var advisory = new CatalogWriter.Statement(catalog, "INSERT INTO Advisory (Id,Name,Database,Title,PublishedAt) VALUES ($0,$1,$2,$3,$4)", 5);
        using var cve = new CatalogWriter.Statement(catalog, "INSERT OR IGNORE INTO AdvisoryCve (AdvisoryId,CveKey) VALUES ($0,$1)", 2);
        using var range = new CatalogWriter.Statement(catalog, "INSERT INTO AdvisoryRange (AdvisoryId,Ecosystem,Package,Introduced,Fixed,LastAffected,Pocket) VALUES ($0,$1,$2,$3,$4,$5,$6)", 7);
        using var max = catalog.CreateCommand();
        max.Transaction = tx;
        max.CommandText = "SELECT COALESCE(MAX(Id),0) FROM Advisory";
        var id = (long)max.ExecuteScalar()!;

        var count = 0;
        foreach (var r in records)
        {
            if (!replaceAll) Delete("(SELECT Id FROM Advisory WHERE Database=$db AND Name=$name)", r.Id);
            count++;
            if (r.Withdrawn || r.Ranges.Count == 0) continue;
            advisory.Run(tx, ++id, r.Id, database, r.Title, r.PublishedAt);
            foreach (var c in r.Cves) cve.Run(tx, id, c.Key);
            foreach (var a in r.Ranges) range.Run(tx, id, a.Ecosystem, a.Package, a.Introduced, a.Fixed, a.LastAffected, a.Pocket);
        }

        tx.Commit();
        return count;

        void Delete(string which, string? name)
        {
            foreach (var sql in new[] { $"DELETE FROM AdvisoryCve WHERE AdvisoryId IN {which}", $"DELETE FROM AdvisoryRange WHERE AdvisoryId IN {which}", $"DELETE FROM Advisory WHERE Id IN {which}" })
            {
                using var command = catalog.CreateCommand();
                command.Transaction = tx;
                command.CommandText = sql;
                command.Parameters.AddWithValue("$db", database);
                if (name is not null) command.Parameters.AddWithValue("$name", name);
                command.ExecuteNonQuery();
            }
        }
    }
}
