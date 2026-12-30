using System.IO.Compression;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Text.Json.Serialization;
using CentinelaCVE.Core;
using CentinelaCVE.Core.Verdicts;
using CentinelaCVE.Infrastructure.Data;
using Microsoft.Data.Sqlite;

namespace CentinelaCVE.Infrastructure.Sources;

/// <summary>Debian Security Tracker: every CVE of every source package in the current releases.</summary>
public sealed class DebianTrackerSource(HttpFetcher http) : SnapshotSource(http)
{
    public const string Distro = "debian";

    public override string Id => Distro;
    protected override string Url => "https://security-tracker.debian.org/tracker/data/json";

    private sealed record Issue([property: JsonPropertyName("releases")] Dictionary<string, ReleaseState>? Releases);
    private sealed record ReleaseState(
        [property: JsonPropertyName("status")] string? Status,
        [property: JsonPropertyName("fixed_version")] string? FixedVersion,
        [property: JsonPropertyName("urgency")] string? Urgency);

    protected override DateTime? Import(SqliteConnection catalog, FetchResult data)
    {
        var tracker = JsonSerializer.Deserialize<Dictionary<string, Dictionary<string, Issue>>>(data.Content) ?? [];
        var byRelease = new Dictionary<string, List<(long, string, StatementKind, string?, string?)>>();
        foreach (var (package, issues) in tracker)
        {
            foreach (var (name, issue) in issues)
            {
                if (!CveId.TryParse(name, out var cve)) continue; // "TEMP-…" entries have no public identifier yet.
                foreach (var (release, state) in issue.Releases ?? [])
                {
                    var (kind, version) = Read(state);
                    if (!byRelease.TryGetValue(release, out var rows)) byRelease[release] = rows = [];
                    rows.Add((cve.Key, package, kind, version, null));
                }
            }
        }

        if (byRelease.Count == 0) throw new InvalidDataException("Empty Debian tracker");
        foreach (var (release, rows) in byRelease) DistroTables.Replace(catalog, Distro, release, rows, null);
        return null;
    }

    private static (StatementKind, string?) Read(ReleaseState s) => s switch
    {
        { Status: "resolved", FixedVersion: "0" } => (StatementKind.NotAffected, null),
        { Status: "resolved", FixedVersion.Length: > 0 and < 200 } => (StatementKind.FixedIn, s.FixedVersion),
        { Status: "open", Urgency: "unimportant" } => (StatementKind.Unimportant, null),
        { Status: "open", Urgency: "end-of-life" } => (StatementKind.Undetermined, null),
        { Status: "open" } => (StatementKind.Affected, null),
        _ => (StatementKind.Undetermined, null),
    };
}

/// <summary>Package index of one release, used only to find the source package of an installed one.</summary>
public sealed partial class DebianPackagesSource(HttpFetcher http, string release) : SnapshotSource(http)
{
    public override string Id => $"debian-packages:{release}";
    protected override string Url => $"https://deb.debian.org/debian/dists/{release}/main/binary-amd64/Packages.gz";

    /// <summary>"+b7" marks a rebuild of the same source.</summary>
    [GeneratedRegex(@"\+b\d+$", RegexOptions.CultureInvariant, 250)]
    private static partial Regex Rebuild();

    protected override DateTime? Import(SqliteConnection catalog, FetchResult data)
    {
        var packages = new Dictionary<(string Binary, string Source), VersionOrigin>();
        using var reader = new StreamReader(new GZipStream(new MemoryStream(data.Content), CompressionMode.Decompress));
        string? binary = null, source = null, version = null, sourceVersion = null;
        while (true)
        {
            var line = reader.ReadLine();
            if (string.IsNullOrEmpty(line))
            {
                if (binary is not null)
                    packages[(binary, source ?? binary)] = sourceVersion is null || Rebuild().Replace(version ?? "", "") == sourceVersion ? VersionOrigin.Source : VersionOrigin.OwnNumbering;
                binary = source = version = sourceVersion = null;
                if (line is null) break;
            }
            else if (line.StartsWith("Package: ", StringComparison.Ordinal)) binary = Cut(line[9..].Trim(), 200);
            // "Source: openssl (3.0.1-1)" carries a version only when it differs.
            else if (line.StartsWith("Source: ", StringComparison.Ordinal)) {
                var parts = line[8..].Split('(', ')');
                source = Cut(parts[0].Trim(), 200);
                sourceVersion = parts.Length > 1 ? parts[1].Trim() : null;
            }
            else if (line.StartsWith("Version: ", StringComparison.Ordinal)) version = line[9..].Trim();
        }

        using var tx = catalog.BeginTransaction();
        DistroTables.ReplacePackages(catalog, tx, DebianTrackerSource.Distro, release, packages.Select(p => (p.Key.Binary, p.Key.Source, p.Value)));
        tx.Commit();
        return null;
    }
}
