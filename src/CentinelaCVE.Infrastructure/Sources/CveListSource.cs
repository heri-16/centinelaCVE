using System.Collections.Concurrent;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Text.Json;
using System.Threading.Channels;
using CentinelaCVE.Core;
using CentinelaCVE.Infrastructure.Data;
using Microsoft.Data.Sqlite;

namespace CentinelaCVE.Infrastructure.Sources;

/// <summary>
/// CVE List V5. First run: full baseline from the latest release. Later: end-of-day deltas for the days missed,
/// then today's changes, one by one when few or as a zip when many.
/// </summary>
public sealed class CveListSource(HttpFetcher http, AppPaths paths, TimeProvider clock) : ISource
{
    private const string Repo = "https://github.com/CVEProject/cvelistV5/releases/download";
    private const string Raw = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves";
    private const string LatestRelease = "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest";
    private const int MaxSingleRecords = 150;
    private const int MaxDaysOfDeltas = 30;
    private const long MaxRecordBytes = 32_000_000;

    private sealed record Delta(DateTime FetchTime, List<DeltaItem>? New, List<DeltaItem>? Updated);
    private sealed record DeltaItem(string? CveId);

    public string Id => SourceIds.CveList;

    public async Task SyncAsync(SqliteConnection catalog, SourceState state, IProgress<SyncProgress>? progress, CancellationToken ct)
    {
        progress?.Report(new(Id, SyncStage.Checking));
        var today = clock.GetUtcNow().UtcDateTime.Date;
        var cursor = ParseCursor(state.Cursor);
        if (cursor is null || (today - cursor.Value.Date).TotalDays > MaxDaysOfDeltas || cursor > today.AddDays(1))
        {
            await ImportLatestReleaseAsync(catalog, state, baseline: true, progress, ct);
            return;
        }

        for (var day = cursor.Value.Date; day < today; day = day.AddDays(1))
        {
            var d = day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            try
            {
                await ImportZipAsync(catalog, $"{Repo}/cve_{d}_at_end_of_day/{d}_delta_CVEs_at_end_of_day.zip", false, progress, ct);
            }
            catch (HttpRequestException e) when (e.StatusCode == HttpStatusCode.NotFound && day == today.AddDays(-1))
            {
                return; // Yesterday's file is published shortly after midnight UTC; the next sync will find it.
            }

            SetCursor(state, day.AddDays(1));
        }

        await ImportTodayAsync(catalog, state, progress, ct);
    }

    private async Task ImportTodayAsync(SqliteConnection catalog, SourceState state, IProgress<SyncProgress>? progress, CancellationToken ct)
    {
        var cursor = ParseCursor(state.Cursor)!.Value;
        var ids = new HashSet<CveId>();
        DateTime? newest = null;

        // The log is newest first and large, so reading stops at the last change already applied.
        await using (var log = await http.OpenAsync(Raw + "/deltaLog.json", ct))
        {
            await foreach (var delta in JsonSerializer.DeserializeAsyncEnumerable<Delta>(log, JsonSerializerOptions.Web, ct))
            {
                if (delta is null) continue;
                if (delta.FetchTime.ToUniversalTime() <= cursor || ids.Count > MaxSingleRecords) break;
                newest ??= delta.FetchTime.ToUniversalTime();
                foreach (var item in (delta.New ?? []).Concat(delta.Updated ?? []))
                    if (CveId.TryParse(item.CveId, out var id)) ids.Add(id);
            }
        }

        if (newest is null) return;
        if (ids.Count > MaxSingleRecords)
        {
            await ImportLatestReleaseAsync(catalog, state, baseline: false, progress, ct);
            return;
        }

        var records = new ConcurrentBag<CveRecord>();
        var done = 0;
        await Parallel.ForEachAsync(ids, new ParallelOptions { MaxDegreeOfParallelism = 6, CancellationToken = ct }, async (id, token) =>
        {
            var url = string.Create(CultureInfo.InvariantCulture, $"{Raw}/{id.Year}/{id.Number / 1000}xxx/{id}.json");
            var data = await http.GetAsync(url, MaxRecordBytes, null, token);
            if (CveListParser.Parse(data!.Content) is { } record && record.Id == id) records.Add(record);
            progress?.Report(new(Id, SyncStage.Downloading, (double)Interlocked.Increment(ref done) / ids.Count, done));
        });
        await using var writer = new CatalogWriter(catalog);
        writer.Upsert(records);
        SetCursor(state, newest.Value);
    }

    private async Task ImportLatestReleaseAsync(SqliteConnection catalog, SourceState state, bool baseline, IProgress<SyncProgress>? progress, CancellationToken ct)
    {
        var release = await http.GetAsync(LatestRelease, 5_000_000, null, ct);
        using var doc = JsonDocument.Parse(release!.Content);
        var tag = doc.RootElement.GetProperty("tag_name").GetString() ?? "";
        var assets = doc.RootElement.GetProperty("assets").EnumerateArray()
            .Select(a => a.GetProperty("browser_download_url").GetString() ?? "")
            .Where(u => u.StartsWith(Repo + "/", StringComparison.Ordinal)).ToList();
        var full = assets.FirstOrDefault(u => u.Contains("_all_CVEs_at_midnight", StringComparison.Ordinal));
        var delta = assets.FirstOrDefault(u => u.Contains("_delta_CVEs_at_", StringComparison.Ordinal));
        if (delta is null || !TryReleaseTime(tag, out var releaseTime)) throw new InvalidDataException("Unexpected CVE List release layout");

        if (baseline)
        {
            if (full is null || !DateTime.TryParseExact(Path.GetFileName(full)[..10], "yyyy-MM-dd", CultureInfo.InvariantCulture,
                    DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var midnight))
            {
                throw new InvalidDataException("The release has no baseline");
            }

            await ImportZipAsync(catalog, full, true, progress, ct);
            SetCursor(state, midnight);
            // An end-of-day release belongs to the day the baseline opened; its delta completes it.
        }

        await ImportZipAsync(catalog, delta, false, progress, ct);
        SetCursor(state, releaseTime);
    }

    private static bool TryReleaseTime(string tag, out DateTime time)
    {
        time = default;
        const DateTimeStyles utc = DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal;
        if (tag.EndsWith("_at_end_of_day", StringComparison.Ordinal) && tag.Length >= 14
            && DateTime.TryParseExact(tag.AsSpan(4, 10), "yyyy-MM-dd", CultureInfo.InvariantCulture, utc, out time))
        {
            time = time.AddDays(1);
            return true;
        }

        return DateTime.TryParseExact(tag, "'cve_'yyyy-MM-dd'_'HHmm'Z'", CultureInfo.InvariantCulture, utc, out time);
    }

    private async Task ImportZipAsync(SqliteConnection catalog, string url, bool nested, IProgress<SyncProgress>? progress, CancellationToken ct)
    {
        var file = Path.Combine(paths.Downloads, Path.GetFileName(new Uri(url).LocalPath));
        // Partial downloads of other releases can no longer be resumed.
        foreach (var old in Directory.EnumerateFiles(paths.Downloads).Where(f => !f.StartsWith(file, StringComparison.Ordinal))) File.Delete(old);

        await http.DownloadAsync(url, file, 4_000_000_000,
            new InlineProgress<(long Done, long? Total)>(p => progress?.Report(new(Id, SyncStage.Downloading, p.Total > 0 ? (double)p.Done / p.Total : null))), ct);
        try
        {
            await Task.Run(() => ImportArchiveAsync(catalog, file, nested, progress, ct), ct);
        }
        catch (InvalidDataException)
        {
            File.Delete(file); // Damaged: download it again next time.
            throw;
        }

        File.Delete(file);
    }

    /// <summary>Entries are read in memory by name; nothing is extracted to a path taken from the archive.</summary>
    public async Task ImportArchiveAsync(SqliteConnection catalog, string file, bool nested, IProgress<SyncProgress>? progress, CancellationToken ct)
    {
        var inner = file + ".inner";
        try
        {
            if (nested)
            {
                using var outer = ZipFile.OpenRead(file);
                var entry = outer.Entries.SingleOrDefault(e => e.Name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
                    ?? throw new InvalidDataException("The baseline has no inner archive");
                if (new DriveInfo(Path.GetDirectoryName(Path.GetFullPath(file))!).AvailableFreeSpace < entry.Length * 5) throw new InsufficientDiskSpaceException();
                await using var target = new FileStream(inner, FileMode.Create, FileAccess.Write, FileShare.None);
                await using var source = entry.Open();
                await source.CopyToAsync(target, ct);
            }

            await ImportRecordsAsync(catalog, nested ? inner : file, progress, ct);
        }
        finally
        {
            File.Delete(inner);
        }
    }

    private async Task ImportRecordsAsync(SqliteConnection catalog, string file, IProgress<SyncProgress>? progress, CancellationToken ct)
    {
        using var zip = ZipFile.OpenRead(file);
        var entries = zip.Entries.Where(e => e.Name.StartsWith("CVE-", StringComparison.Ordinal) && e.Name.EndsWith(".json", StringComparison.Ordinal)).ToList();
        if (entries.Count == 0) throw new InvalidDataException("The archive has no CVE records");

        // One reader, several parsers, one database writer. Bounded queues keep memory flat.
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var raw = Channel.CreateBounded<byte[]>(256);
        var parsed = Channel.CreateBounded<CveRecord>(2048);
        var failures = 0;

        var read = Guard(async () =>
        {
            foreach (var entry in entries)
            {
                if (entry.Length > MaxRecordBytes) { Interlocked.Increment(ref failures); continue; }
                var bytes = new byte[entry.Length];
                await using (var s = entry.Open()) await s.ReadExactlyAsync(bytes, stop.Token);
                await raw.Writer.WriteAsync(bytes, stop.Token);
            }
        }, raw.Writer);

        var parse = Guard(() => Task.WhenAll(Enumerable.Range(0, Math.Clamp(Environment.ProcessorCount - 1, 1, 6)).Select(_ => Task.Run(async () =>
        {
            await foreach (var bytes in raw.Reader.ReadAllAsync(stop.Token))
            {
                CveRecord? record = null;
                try { record = CveListParser.Parse(bytes); }
                catch (JsonException) { }
                if (record is null) Interlocked.Increment(ref failures);
                else await parsed.Writer.WriteAsync(record, stop.Token);
            }
        }, stop.Token))), parsed.Writer);

        var write = Guard(async () =>
        {
            await using var writer = new CatalogWriter(catalog);
            var batch = new List<CveRecord>(2000);
            long done = 0;
            await foreach (var record in parsed.Reader.ReadAllAsync(stop.Token))
            {
                batch.Add(record);
                if (batch.Count == 2000) Flush();
            }

            Flush();

            void Flush()
            {
                writer.Upsert(batch);
                done += batch.Count;
                batch.Clear();
                progress?.Report(new(Id, SyncStage.Importing, (double)done / entries.Count, done));
            }
        }, null);

        try
        {
            await Task.WhenAll(read, parse, write);
        }
        catch when (new[] { read, parse, write }.SelectMany(t => t.Exception?.InnerExceptions ?? Enumerable.Empty<Exception>())
                        .FirstOrDefault(e => e is not OperationCanceledException) is { } cause)
        {
            // The first failure cancels the other stages; report it rather than the cancellation.
            throw cause is InvalidDataException or IOException ? cause : new InvalidOperationException("Import failed", cause);
        }

        // A few malformed records are tolerable; many mean the format changed and the cursor must not advance.
        if (failures > Math.Max(5, entries.Count / 100)) throw new InvalidDataException($"{failures} unreadable CVE records");

        async Task Guard(Func<Task> work, object? output)
        {
            try { await Task.Run(work, stop.Token); }
            catch { await stop.CancelAsync(); throw; }
            finally
            {
                (output as ChannelWriter<byte[]>)?.TryComplete();
                (output as ChannelWriter<CveRecord>)?.TryComplete();
            }
        }
    }

    private static DateTime? ParseCursor(string? cursor) =>
        DateTime.TryParse(cursor, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var d) ? d.ToUniversalTime() : null;

    private static void SetCursor(SourceState state, DateTime time)
    {
        state.Cursor = time.ToString("O", CultureInfo.InvariantCulture);
        state.DataDate = time;
    }

    private sealed class InlineProgress<T>(Action<T> report) : IProgress<T>
    {
        public void Report(T value) => report(value);
    }
}
