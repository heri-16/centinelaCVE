using System.Globalization;
using System.Text.Json;
using CentinelaCVE.Core;

namespace CentinelaCVE.Infrastructure.Sources;

/// <summary>Reads CVE Record Format 5.x. Every field is external input: wrong types and oversized text are tolerated or cut.</summary>
public static class CveListParser
{
    private const int MaxDescription = 20_000;
    private const int MaxField = 512;

    public static CveRecord? Parse(ReadOnlyMemory<byte> json)
    {
        using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 64 });
        var root = doc.RootElement;
        if (Prop(root, "cveMetadata") is not { } meta || !CveId.TryParse(Text(meta, "cveId"), out var id)
            || Prop(root, "containers") is not { } containers || Prop(containers, "cna") is not { } cna)
        {
            return null;
        }

        var rejected = Text(meta, "state") == "REJECTED";
        var scores = new List<CvssEntry>();
        var ranges = new List<VersionRange>();
        var references = new Dictionary<string, ReferenceEntry>(StringComparer.Ordinal);

        // The CNA comes first: its scores are preferred over those added by others.
        foreach (var container in Items(containers, "adp").Prepend(cna))
        {
            var source = container.Equals(cna)
                ? Text(meta, "assignerShortName") ?? "CNA"
                : Text(container, "title") ?? (Prop(container, "providerMetadata") is { } p ? Text(p, "shortName") : null) ?? "ADP";
            ReadScores(container, source, scores);
            ReadAffected(container, ranges);
            ReadReferences(container, source, references);
        }

        return new CveRecord(id, Text(cna, "title"), Description(cna, rejected), rejected,
            Date(meta, "datePublished"), Date(meta, "dateUpdated"),
            scores, [.. ranges.Distinct()], [.. references.Values]);
    }

    private static string Description(JsonElement cna, bool rejected)
    {
        var all = Items(cna, rejected ? "rejectedReasons" : "descriptions").ToList();
        var english = all.Where(d => Text(d, "lang")?.StartsWith("en", StringComparison.OrdinalIgnoreCase) == true).ToList();
        return string.Join("\n\n", (english.Count > 0 ? english : all).Select(d => Text(d, "value", MaxDescription)).OfType<string>());
    }

    private static void ReadScores(JsonElement container, string source, List<CvssEntry> scores)
    {
        var found = new List<CvssEntry>();
        foreach (var metric in Items(container, "metrics"))
        {
            foreach (var (name, version) in new[] { ("cvssV4_0", "4.0"), ("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV2_0", "2.0") })
            {
                if (Prop(metric, name) is not { } cvss || Prop(cvss, "baseScore") is not { ValueKind: JsonValueKind.Number } n
                    || !n.TryGetDouble(out var score) || score is < 0 or > 10)
                {
                    continue;
                }

                // Severity is derived from the score instead of trusting the label.
                found.Add(new CvssEntry(source, version, Text(cvss, "vectorString"), score, SeverityScale.FromScore(score, version == "2.0")));
            }
        }

        scores.AddRange(found.Distinct().OrderByDescending(s => s.Version, StringComparer.Ordinal).ThenByDescending(s => s.Score));
    }

    private static void ReadAffected(JsonElement container, List<VersionRange> ranges)
    {
        foreach (var affected in Items(container, "affected"))
        {
            string? vendor = Name(affected, "vendor"), product = Name(affected, "product"), package = Name(affected, "packageName");
            if (vendor is null && product is null && package is null) continue;
            var defaultStatus = Status(affected, "defaultStatus");
            var before = ranges.Count;

            foreach (var v in Items(affected, "versions"))
            {
                var type = Text(v, "versionType");
                // Commit hashes have no order, so they cannot be compared with an installed version.
                if (type is "git" or "original_commit_for_fix") continue;
                string? start = Bound(v, "version"), end = Bound(v, "lessThan"), last = Bound(v, "lessThanOrEqual");
                if (start is null && end is null && last is null) continue;
                var status = Status(v, "status");
                if (end is null && last is null) last = start;

                // "changes" moves the status at given versions inside the range.
                foreach (var change in Items(v, "changes"))
                {
                    if (Bound(change, "at") is not { } at) continue;
                    ranges.Add(new VersionRange(vendor, product, package, type, start, at, null, status, defaultStatus));
                    start = at;
                    status = Status(change, "status");
                }

                ranges.Add(new VersionRange(vendor, product, package, type, start, end, last, status, defaultStatus));
            }

            if (ranges.Count == before)
            {
                // No versions at all: the default covers the whole product. Versions we cannot read: unknown.
                var whole = Items(affected, "versions").Any() ? AffectedStatus.Unknown : defaultStatus;
                ranges.Add(new VersionRange(vendor, product, package, null, null, null, null, whole, defaultStatus));
            }
        }
    }

    private static void ReadReferences(JsonElement container, string source, Dictionary<string, ReferenceEntry> references)
    {
        foreach (var r in Items(container, "references"))
        {
            var url = Text(r, "url", 2048);
            if (!SafeUrl.IsWeb(url)) continue;
            var exploit = Items(r, "tags").Any(t => t.ValueKind == JsonValueKind.String && t.GetString() == "exploit");
            if (references.TryGetValue(url!, out var known)) references[url!] = known with { IsExploit = known.IsExploit || exploit };
            else references[url!] = new ReferenceEntry(url!, source, exploit);
        }
    }

    private static string? Name(JsonElement e, string name) => Text(e, name) is { } s && s.ToLowerInvariant() is not ("n/a" or "unknown" or "unspecified") ? s : null;

    private static string? Bound(JsonElement e, string name) =>
        Text(e, name) is { } s && s.ToLowerInvariant() is not ("n/a" or "unspecified" or "unknown" or "-") ? s : null;

    private static AffectedStatus Status(JsonElement e, string name) => Text(e, name) switch
    {
        "affected" => AffectedStatus.Affected,
        "unaffected" => AffectedStatus.Unaffected,
        _ => AffectedStatus.Unknown,
    };

    private static DateTime? Date(JsonElement e, string name) =>
        DateTime.TryParse(Text(e, name), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var d) ? d : null;

    private static JsonElement? Prop(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var p) ? p : null;

    private static IEnumerable<JsonElement> Items(JsonElement e, string name) =>
        Prop(e, name) is { ValueKind: JsonValueKind.Array } a ? a.EnumerateArray() : [];

    private static string? Text(JsonElement e, string name, int max = MaxField)
    {
        if (Prop(e, name) is not { ValueKind: JsonValueKind.String } p) return null;
        var s = p.GetString()!.Trim();
        return s.Length == 0 ? null : s.Length > max ? s[..max] : s;
    }
}
