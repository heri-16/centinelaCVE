using System.Globalization;
using System.Text.Json;
using CentinelaCVE.Core;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Secrets;
using CentinelaCVE.Infrastructure.Sources;
using Microsoft.EntityFrameworkCore;

namespace CentinelaCVE.Infrastructure.Checks;

/// <summary>NVD answers 404 to a key it does not know; an unknown CVE is a normal answer without records.</summary>
public sealed class InvalidKeyException() : Exception("NVD did not accept the key");

/// <summary>
/// NVD as a complement for the CVE on screen, and only on request: it sees the CVE number and nothing else.
/// It may lack CVSS or CPE, and it never takes part in a verdict.
/// </summary>
public sealed class NvdLookup(HttpFetcher http, Database database, ISecretStore secrets, TimeProvider clock)
{
    public async Task FetchAsync(CveId cve, CancellationToken ct = default)
    {
        string? key = null;
        // The key only raises the request limit, so a closed keyring is no obstacle.
        try { key = await secrets.GetAsync(SecretNames.NvdKey, ct); }
        catch (KeyringUnavailableException) { }

        FetchResult? data;
        try { data = await http.GetAsync("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + cve, 20_000_000, null, ct, key is null ? null : ("apiKey", key)); }
        catch (HttpRequestException e) when (key is not null && e.StatusCode == System.Net.HttpStatusCode.NotFound) { throw new InvalidKeyException(); }
        var record = Parse(data!.Content, cve) ?? throw new KeyNotFoundException("NVD does not have this CVE");
        record.FetchedAt = clock.GetUtcNow().UtcDateTime;
        await using var db = database.OpenCatalog();
        await db.NvdRecords.Where(n => n.CveKey == cve.Key).ExecuteDeleteAsync(ct);
        db.NvdRecords.Add(record);
        await db.SaveChangesAsync(ct);
    }

    public static NvdRecord? Parse(ReadOnlyMemory<byte> json, CveId cve)
    {
        using var doc = JsonDocument.Parse(json);
        var item = Items(doc.RootElement, "vulnerabilities").Select(v => v.TryGetProperty("cve", out var c) ? c : default).FirstOrDefault(c => Text(c, "id") == cve.ToString());
        if (item.ValueKind != JsonValueKind.Object) return null;

        var record = new NvdRecord { CveKey = cve.Key, Status = Text(item, "vulnStatus") ?? "" };
        if (item.TryGetProperty("metrics", out var metrics))
        {
            // Newest CVSS first; within it, NVD's own analysis ("Primary") before the one it repeats from others.
            foreach (var name in new[] { "cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2" })
            {
                var metric = Items(metrics, name).OrderByDescending(m => Text(m, "source") == "nvd@nist.gov").FirstOrDefault();
                if (metric.ValueKind != JsonValueKind.Object || !metric.TryGetProperty("cvssData", out var cvss)
                    || !cvss.TryGetProperty("baseScore", out var score) || !score.TryGetDouble(out var value) || value is < 0 or > 10) continue;
                (record.Score, record.Vector, record.CvssVersion, record.CvssSource) = (value, Text(cvss, "vectorString"), Text(cvss, "version"), Text(metric, "source"));
                break;
            }
        }

        record.Weaknesses = Join(Items(item, "weaknesses").SelectMany(w => Items(w, "description")).Select(d => Text(d, "value")).Where(w => w?.StartsWith("CWE-", StringComparison.Ordinal) == true), 20);
        record.Cpes = Join(Items(item, "configurations").SelectMany(c => Items(c, "nodes")).SelectMany(n => Items(n, "cpeMatch"))
            .Where(m => m.TryGetProperty("vulnerable", out var v) && v.ValueKind == JsonValueKind.True).Select(Describe), 15);
        record.UpdatedAt = DateTime.TryParse(Text(item, "lastModified"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var d) ? d : null;
        return record;
    }

    private static string? Describe(JsonElement match)
    {
        if (Text(match, "criteria") is not { } cpe) return null;
        var limits = new[] { ("versionStartIncluding", ">="), ("versionStartExcluding", ">"), ("versionEndIncluding", "<="), ("versionEndExcluding", "<") }
            .Select(l => Text(match, l.Item1) is { } v ? $"{l.Item2} {v}" : null).Where(l => l is not null);
        return $"{cpe} {string.Join(", ", limits)}".Trim();
    }

    private static string Join(IEnumerable<string?> values, int max) => string.Join('\n', values.Where(v => v is not null).Distinct().Take(max));

    private static IEnumerable<JsonElement> Items(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.Array ? p.EnumerateArray() : [];

    private static string? Text(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String && p.GetString() is { Length: > 0 and < 600 } s ? s : null;
}
