using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml;
using CentinelaCVE.Core;
using CentinelaCVE.Core.Verdicts;
using CentinelaCVE.Infrastructure.Data;
using Microsoft.Data.Sqlite;
using SharpCompress.Compressors;
using SharpCompress.Compressors.BZip2;

namespace CentinelaCVE.Infrastructure.Sources;

/// <summary>Canonical's OVAL feed of one Ubuntu release: fixed and pending CVEs per source package, plus the binaries of each source.</summary>
public sealed partial class UbuntuOvalSource(HttpFetcher http, string release) : SnapshotSource(http)
{
    public const string Distro = "ubuntu";

    public override string Id => $"{Distro}:{release}";
    protected override string Url => $"https://security-metadata.canonical.com/oval/com.ubuntu.{release}.cve.oval.xml.bz2";

    // "openssh source package in jammy, is affected and has been fixed (note: '1:8.9p1-3ubuntu0.10')."
    // "'linux' kernel in jammy was vulnerable but has been fixed (note: '5.15.0-53.59')."
    [GeneratedRegex(@"^'?(?<pkg>[a-z0-9][a-z0-9+.\-]*)'? (?:source package|kernel) in (?<where>[a-z0-9/\-]+),? (?:(?<fixed>(?:is affected and|was vulnerable but) has been fixed \(note: '(?<version>[^']{1,200})'\))|(?<maybe>might be affected and may need fixing))", RegexOptions.CultureInvariant, 250)]
    private static partial Regex StatusPhrase();

    [GeneratedRegex(@"^The '(?<pkg>[^']+)' package binaries$", RegexOptions.CultureInvariant, 250)]
    private static partial Regex BinariesPhrase();

    protected override DateTime? Import(SqliteConnection catalog, FetchResult data)
    {
        DateTime? date = null;
        var statuses = new HashSet<(long Cve, string Package, StatementKind Kind, string? Fixed, string? Pocket)>();
        var packages = new HashSet<(string Binary, string Source)>();
        var unread = 0;

        using var plain = new BZip2Stream(new MemoryStream(data.Content), CompressionMode.Decompress, true);
        using var xml = XmlReader.Create(plain, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, IgnoreWhitespace = true, IgnoreComments = true, MaxCharactersInDocument = 3_000_000_000 });
        CveId? cve = null;
        while (xml.Read())
        {
            if (xml.NodeType != XmlNodeType.Element) continue;
            switch (xml.LocalName)
            {
                case "timestamp" when date is null:
                    date = Utc(xml.ReadElementContentAsString());
                    break;
                case "definition":
                    cve = null;
                    break;
                case "reference" when xml.GetAttribute("source") == "CVE":
                    cve = CveId.TryParse(xml.GetAttribute("ref_id"), out var id) ? id : null;
                    break;
                case "criterion" when cve is not null && xml.GetAttribute("comment") is { } comment && !comment.StartsWith("Is kernel", StringComparison.Ordinal):
                    var m = StatusPhrase().Match(comment);
                    if (!m.Success) { unread++; break; }
                    var where = m.Groups["where"].Value;
                    var pocket = where.Contains('/') ? where[..where.IndexOf('/')] : null;
                    statuses.Add((cve.Value.Key, m.Groups["pkg"].Value,
                        m.Groups["fixed"].Success ? StatementKind.FixedIn : StatementKind.MaybeAffected,
                        m.Groups["fixed"].Success ? m.Groups["version"].Value : null, pocket));
                    break;
                case "constant_variable" when BinariesPhrase().Match(xml.GetAttribute("comment") ?? "") is { Success: true } b:
                    using (var values = xml.ReadSubtree())
                    {
                        while (values.Read())
                            if (values is { NodeType: XmlNodeType.Text, Value.Length: < 200 }) packages.Add((values.Value.Trim(), b.Groups["pkg"].Value));
                    }

                    break;
            }
        }

        // New wording would silently drop statements, and a dropped statement could look like "no data" or worse.
        if (unread > Math.Max(20, statuses.Count / 100)) throw new InvalidDataException($"{unread} unknown Ubuntu status phrases");
        DistroTables.Replace(catalog, Distro, release, statuses,
            packages.Select(p => (p.Binary, p.Source, p.Binary == p.Source ? VersionOrigin.Source : VersionOrigin.Unverified)));
        return date;
    }
}

public static class DistroTables
{
    public static void Replace(SqliteConnection catalog, string distro, string release,
        IEnumerable<(long Cve, string Package, StatementKind Kind, string? Fixed, string? Pocket)> statuses,
        IEnumerable<(string Binary, string Source, VersionOrigin Origin)>? packages)
    {
        using var tx = catalog.BeginTransaction();
        // Rows fetched on request are kept: they answer what the bulk feed leaves open.
        CatalogWriter.Replace(catalog, tx, "DistroStatus", ["CveKey", "Distro", "Release", "Package", "Status", "FixedVersion", "Pocket"],
            statuses.Select(s => new object?[] { s.Cve, distro, release, s.Package, (int)s.Kind, s.Fixed, s.Pocket }),
            "Distro=$d AND Release=$r AND FetchedOnline IS NULL", ("$d", distro), ("$r", release));
        if (packages is not null) ReplacePackages(catalog, tx, distro, release, packages);
        tx.Commit();
    }

    public static void ReplacePackages(SqliteConnection catalog, SqliteTransaction tx, string distro, string release, IEnumerable<(string Binary, string Source, VersionOrigin Origin)> packages) =>
        CatalogWriter.Replace(catalog, tx, "DistroPackage", ["Distro", "Release", "Binary", "Source", "Origin"],
            packages.Select(p => new object?[] { distro, release, p.Binary, p.Source, (int)p.Origin }), "Distro=$d AND Release=$r", ("$d", distro), ("$r", release));
}
