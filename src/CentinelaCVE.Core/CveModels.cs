namespace CentinelaCVE.Core;

public enum AffectedStatus { Unknown = 0, Affected = 1, Unaffected = 2 }

/// <summary>
/// Versions v with Introduced &lt;= v and v &lt; Fixed (or v &lt;= LastAffected) have <see cref="Status"/>.
/// All bounds null: the source names the product but gives no comparable version.
/// </summary>
public sealed record VersionRange(
    string? Vendor, string? Product, string? Package, string? VersionType,
    string? Introduced, string? Fixed, string? LastAffected,
    AffectedStatus Status, AffectedStatus DefaultStatus);

public sealed record CvssEntry(string Source, string Version, string? Vector, double Score, Severity Severity);

public sealed record ReferenceEntry(string Url, string Source, bool IsExploit);

public sealed record CveRecord(
    CveId Id, string? Title, string Description, bool IsRejected,
    DateTime? PublishedAt, DateTime? UpdatedAt,
    IReadOnlyList<CvssEntry> Scores,
    IReadOnlyList<VersionRange> Ranges,
    IReadOnlyList<ReferenceEntry> References)
{
    /// <summary>Entries are stored by preference, so the first is the one shown.</summary>
    public CvssEntry? BestScore => Scores.Count > 0 ? Scores[0] : null;
}

/// <summary>Sort order for anything shown to the user: KEV, then EPSS, then CVSS.</summary>
public readonly record struct Priority(bool IsKev, double? Epss, double? Cvss) : IComparable<Priority>
{
    public int CompareTo(Priority other)
    {
        var c = IsKev.CompareTo(other.IsKev);
        if (c == 0) c = (Epss ?? -1).CompareTo(other.Epss ?? -1);
        return c != 0 ? c : (Cvss ?? -1).CompareTo(other.Cvss ?? -1);
    }
}
