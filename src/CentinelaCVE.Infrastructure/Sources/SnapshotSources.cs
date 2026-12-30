using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using CentinelaCVE.Core;
using CentinelaCVE.Infrastructure.Data;
using Microsoft.Data.Sqlite;

namespace CentinelaCVE.Infrastructure.Sources;

/// <summary>Small feeds published whole. The ETag avoids downloading them again when nothing changed.</summary>
public abstract class SnapshotSource(HttpFetcher http) : ISource
{
    public abstract string Id { get; }
    protected abstract string Url { get; }
    protected abstract DateTime? Import(SqliteConnection catalog, FetchResult data);

    public async Task SyncAsync(SqliteConnection catalog, SourceState state, IProgress<SyncProgress>? progress, CancellationToken ct)
    {
        progress?.Report(new(Id, SyncStage.Downloading));
        if (await http.GetAsync(Url, 400_000_000, state.ETag, ct) is not { } data) return;
        progress?.Report(new(Id, SyncStage.Importing));
        state.DataDate = Import(catalog, data) ?? data.LastModified?.UtcDateTime;
        state.ETag = data.ETag;
    }

    protected static DateTime? Utc(string? text) =>
        DateTime.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var d) ? d : null;

    protected static string Cut(string? text, int max) => text is null ? "" : text.Length > max ? text[..max] : text;
}

public sealed class KevSource(HttpFetcher http) : SnapshotSource(http)
{
    public override string Id => SourceIds.Kev;
    protected override string Url => "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

    protected override DateTime? Import(SqliteConnection catalog, FetchResult data)
    {
        using var doc = JsonDocument.Parse(data.Content);
        var root = doc.RootElement;
        var rows = new List<object?[]>();
        foreach (var v in root.GetProperty("vulnerabilities").EnumerateArray())
        {
            if (!CveId.TryParse(Text(v, "cveID"), out var id) || !DateOnly.TryParse(Text(v, "dateAdded"), CultureInfo.InvariantCulture, out var added)) continue;
            DateOnly? due = DateOnly.TryParse(Text(v, "dueDate"), CultureInfo.InvariantCulture, out var d) ? d : null;
            rows.Add([id.Key, Cut(Text(v, "vulnerabilityName"), 512), added, due, Cut(Text(v, "requiredAction"), 4000), Text(v, "knownRansomwareCampaignUse") == "Known"]);
        }

        CatalogWriter.ReplaceAll(catalog, "KevEntry", ["CveKey", "Name", "DateAdded", "DueDate", "RequiredAction", "KnownRansomware"], rows);
        return Utc(Text(root, "dateReleased"));

        static string? Text(JsonElement e, string name) =>
            e.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;
    }
}

public sealed class EpssSource(HttpFetcher http) : SnapshotSource(http)
{
    public override string Id => SourceIds.Epss;
    protected override string Url => "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";

    protected override DateTime? Import(SqliteConnection catalog, FetchResult data)
    {
        using var reader = new StreamReader(new GZipStream(new MemoryStream(data.Content), CompressionMode.Decompress));
        var header = reader.ReadLine() ?? "";
        const string marker = "score_date:";
        var at = header.IndexOf(marker, StringComparison.Ordinal);
        CatalogWriter.ReplaceAll(catalog, "EpssScore", ["CveKey", "Score", "Percentile"], Rows());
        return at < 0 ? null : Utc(header[(at + marker.Length)..].Split(',')[0]);

        IEnumerable<object?[]> Rows()
        {
            var lines = 0;
            while (reader.ReadLine() is { } line && ++lines < 5_000_000)
            {
                var f = line.Split(',');
                if (f.Length >= 3 && CveId.TryParse(f[0], out var id) && Unit(f[1], out var score) && Unit(f[2], out var percentile))
                    yield return [id.Key, score, percentile];
            }
        }

        static bool Unit(string s, out double v) =>
            double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out v) && v is >= 0 and <= 1;
    }
}

/// <summary>Reads only the public index (titles and identifiers). Exploit files are never downloaded.</summary>
public sealed class ExploitDbSource(HttpFetcher http) : SnapshotSource(http)
{
    public override string Id => SourceIds.ExploitDb;
    protected override string Url => "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv";

    protected override DateTime? Import(SqliteConnection catalog, FetchResult data)
    {
        DateOnly? newest = null;
        CatalogWriter.ReplaceAll(catalog, "ExploitRef", ["CveKey", "ExploitDbId", "Title", "PublishedAt", "Verified"], Rows());
        return newest?.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc);

        IEnumerable<object?[]> Rows()
        {
            using var reader = new StreamReader(new MemoryStream(data.Content), Encoding.UTF8);
            Dictionary<string, int>? columns = null;
            foreach (var f in Csv.Read(reader))
            {
                if (columns is null)
                {
                    columns = f.Select((name, i) => (name, i)).ToDictionary(x => x.name, x => x.i);
                    if (!new[] { "id", "description", "date_published", "verified", "codes", "date_updated" }.All(columns.ContainsKey))
                        throw new InvalidDataException("Unexpected Exploit-DB columns");
                    continue;
                }

                if (f.Count != columns.Count || !long.TryParse(f[columns["id"]], NumberStyles.None, CultureInfo.InvariantCulture, out var id)) continue;
                DateOnly? published = DateOnly.TryParse(f[columns["date_published"]], CultureInfo.InvariantCulture, out var p) ? p : null;
                if (DateOnly.TryParse(f[columns["date_updated"]], CultureInfo.InvariantCulture, out var u) && (newest is null || u > newest)) newest = u;
                foreach (var code in f[columns["codes"]].Split(';'))
                {
                    if (CveId.TryParse(code, out var cve))
                        yield return [cve.Key, id, Cut(f[columns["description"]], 512), published, f[columns["verified"]] == "1"];
                }
            }
        }
    }
}
