using System.Text.RegularExpressions;
using CentinelaCVE.Core.Versioning;

namespace CentinelaCVE.Core.Verdicts;

public enum Verdict { InsufficientData = 0, NotAffected = 1, Vulnerable = 2 }

public enum Reason
{
    NoRecord, PlatformUnknown, PlatformDataMissing, PackageUnknown, VersionIncomplete, VersionUnreadable,
    ModifiedByKali, BinaryVersion, OtherRelease, SeveralFixes, OtherModuleStream, MaybeAffected, Unimportant, Undetermined, UnfixedNotPublished,
    HasFix, DeclaredNotAffected, OutsideRanges,
    OlderThanFix, NoFixAvailable, InsideRange,
    NameMatchOnly,
}

public enum StatementKind { Undetermined = 0, FixedIn = 1, NotAffected = 2, Affected = 3, MaybeAffected = 4, Unimportant = 5, Ranges = 6 }

/// <summary>
/// Debian and Ubuntu publish fixes with the version of the source package, but some binaries are numbered on their own:
/// libdevmapper is "2:1.02.185-2" and its source, lvm2, "2.03.16-2". Comparing them proves nothing.
/// </summary>
public enum VersionOrigin
{
    /// <summary>The version of the source package, or known to be equal to it.</summary>
    Source,
    /// <summary>A binary package whose publisher does not say whether both versions match.</summary>
    Unverified,
    /// <summary>A binary package known to have its own numbering.</summary>
    OwnNumbering,
    /// <summary>Source version read from the package database: complete by definition, even without epoch or revision.</summary>
    Installed,
}

/// <summary>What one publisher says about one vulnerability in one package of one platform.</summary>
/// <param name="FixedVersion">Required for <see cref="StatementKind.FixedIn"/>.</param>
/// <param name="Pocket">Channel the fix comes from, such as Ubuntu Pro ("esm-apps") or a Red Hat extended stream ("eus").</param>
public sealed record Statement(string Source, DateTime? DataDate, StatementKind Kind, string? FixedVersion = null,
    string? Pocket = null, IReadOnlyList<VersionRange>? Ranges = null);

public sealed record Finding(Verdict Verdict, Reason Reason, string? FixedVersion = null, string? Pocket = null, string? Source = null, DateTime? DataDate = null);

/// <summary>
/// The only place where verdicts are decided. NotAffected always needs an explicit statement from the publisher;
/// anything missing, unreadable or contradictory is InsufficientData.
/// </summary>
public static partial class VerdictEngine
{
    public static Finding Evaluate(Platform platform, string? version, IReadOnlyCollection<Statement> statements, VersionOrigin origin = VersionOrigin.Source)
    {
        if (platform.Kind == PlatformKind.Unknown) return new(Verdict.InsufficientData, Reason.PlatformUnknown);
        version = version?.Trim();
        if (platform.Kind == PlatformKind.Kali && version?.Contains("kali", StringComparison.OrdinalIgnoreCase) == true)
            return new(Verdict.InsufficientData, Reason.ModifiedByKali);
        if (statements.Count == 0) return new(Verdict.InsufficientData, Reason.NoRecord);

        var ranges = statements.Where(s => s.Kind == StatementKind.Ranges).ToList();
        return ranges.Count > 0 ? ByRanges(platform, version, ranges) : ByStatus(platform, version, statements, origin);
    }

    // ---- Distributions ----

    private static Finding ByStatus(Platform platform, string? version, IReadOnlyCollection<Statement> statements, VersionOrigin origin)
    {
        var fixes = statements.Where(s => s is { Kind: StatementKind.FixedIn, FixedVersion.Length: > 0 }).ToList();
        if (fixes.Count > 0)
            return platform.Kind == PlatformKind.RedHat ? ByRedHatFixes(platform, version, fixes) : ByFixes(platform, version, fixes, origin);

        // Without a fix the version is irrelevant; the most serious statement wins.
        foreach (var (kind, verdict, reason) in new[]
                 {
                     (StatementKind.Affected, Verdict.Vulnerable, Reason.NoFixAvailable),
                     (StatementKind.MaybeAffected, Verdict.InsufficientData, Reason.MaybeAffected),
                     (StatementKind.Undetermined, Verdict.InsufficientData, Reason.Undetermined),
                     (StatementKind.Unimportant, Verdict.InsufficientData, Reason.Unimportant),
                     (StatementKind.NotAffected, Verdict.NotAffected, Reason.DeclaredNotAffected),
                 })
        {
            if (statements.FirstOrDefault(s => s.Kind == kind) is { } s) return Result(verdict, reason, s);
        }

        return new(Verdict.InsufficientData, Reason.NoRecord);
    }

    private static Finding ByFixes(Platform platform, string? version, List<Statement> fixes, VersionOrigin origin)
    {
        Statement? pending = null;
        foreach (var fix in fixes)
        {
            if (string.IsNullOrWhiteSpace(version) || origin != VersionOrigin.Installed && Incomplete(platform.Scheme, version, fix.FixedVersion!)) return Result(Verdict.InsufficientData, Reason.VersionIncomplete, fix);
            if (origin == VersionOrigin.OwnNumbering || origin == VersionOrigin.Unverified && !SameNumbering(version!, fix.FixedVersion!))
                return Result(Verdict.InsufficientData, Reason.BinaryVersion, fix);
            switch (VersionComparers.Compare(platform.Scheme, version, fix.FixedVersion))
            {
                case null: return Result(Verdict.InsufficientData, Reason.VersionUnreadable, fix);
                case >= 0: return Result(Verdict.NotAffected, Reason.HasFix, fix);
                default: pending ??= fix; break;
            }
        }

        // The archive has no fix but another channel does: still vulnerable, and that fix is the way out.
        return Result(Verdict.Vulnerable, Reason.OlderThanFix, pending!);
    }

    /// <summary>
    /// Red Hat fixes the same CVE in several streams. A build for 9.2 EUS is compared with the 9.2 fix,
    /// and a modular package only with the fix of its own module version.
    /// </summary>
    private static Finding ByRedHatFixes(Platform platform, string? version, List<Statement> fixes)
    {
        if (string.IsNullOrWhiteSpace(version)) return Result(Verdict.InsufficientData, Reason.VersionIncomplete, fixes[0]);
        var installed = DistTag().Match(version);
        if (installed.Success && installed.Groups["major"].Value != platform.Release) return Result(Verdict.InsufficientData, Reason.OtherRelease, fixes[0]);

        var candidates = fixes;
        if (fixes.Any(f => IsModular(f.FixedVersion!)) || IsModular(version))
        {
            candidates = [.. fixes.Where(f => IsModular(f.FixedVersion!) == IsModular(version) && UpstreamBranch(f.FixedVersion!) == UpstreamBranch(version))];
            if (candidates.Count == 0) return Result(Verdict.InsufficientData, Reason.OtherModuleStream, fixes[0]);
        }

        var minor = installed.Groups["minor"].Value;
        var sameMinor = minor.Length == 0 ? [] : candidates.Where(f => DistTag().Match(f.FixedVersion!).Groups["minor"].Value == minor).ToList();
        var main = candidates.Where(f => f.Pocket is null).ToList();
        candidates = sameMinor.Count > 0 ? sameMinor : main.Count > 0 ? main : candidates;

        if (candidates.FirstOrDefault(f => Incomplete(VersionScheme.Rpm, version, f.FixedVersion!)) is { } incomplete)
            return Result(Verdict.InsufficientData, Reason.VersionIncomplete, incomplete);

        var compared = candidates.Select(f => (Fix: f, Order: VersionComparers.Compare(VersionScheme.Rpm, version, f.FixedVersion))).ToList();
        if (compared.Any(c => c.Order is null)) return Result(Verdict.InsufficientData, Reason.VersionUnreadable, candidates[0]);
        var newest = candidates.Aggregate((a, b) => VersionComparers.Compare(VersionScheme.Rpm, a.FixedVersion, b.FixedVersion) >= 0 ? a : b);
        if (compared.All(c => c.Order >= 0)) return Result(Verdict.NotAffected, Reason.HasFix, newest);
        if (compared.All(c => c.Order < 0)) return Result(Verdict.Vulnerable, Reason.OlderThanFix, newest);
        // Between two advisories for the same CVE: the first may have been incomplete.
        return Result(Verdict.InsufficientData, Reason.SeveralFixes, newest);
    }

    /// <summary>
    /// "8.9p1" against "1:8.9p1-3ubuntu0.10" would compare as older only because parts are missing.
    /// Such versions prove nothing in a distribution that backports fixes.
    /// </summary>
    private static bool Incomplete(VersionScheme scheme, string? version, string reference)
    {
        if (string.IsNullOrWhiteSpace(version)) return true;
        var epoch = Epoch(version);
        var referenceEpoch = Epoch(reference);
        if (epoch.Length == 0 && referenceEpoch.TrimStart('0').Length > 0) return true;
        // "rpm -q" hides the epoch, so an rpm fix with epoch 0 is still comparable; a missing release never is.
        return scheme is VersionScheme.Dpkg or VersionScheme.Rpm && reference.Contains('-') && !version.Contains('-');

        static string Epoch(string v) => v.IndexOf(':') is > 0 and var i ? v[..i] : "";
    }

    /// <summary>Within one stable release, the same epoch and main number mean the same numbering.</summary>
    private static bool SameNumbering(string a, string b)
    {
        var x = Numbering().Match(a);
        var y = Numbering().Match(b);
        return x.Success && y.Success && x.Groups[1].Value == y.Groups[1].Value && x.Groups[2].Value == y.Groups[2].Value;
    }

    [GeneratedRegex(@"^(?:0*(\d*):)?(\d+)", RegexOptions.CultureInvariant, 250)]
    private static partial Regex Numbering();

    [GeneratedRegex(@"[.+]el(?<major>\d+)(?:_(?<minor>\d+)|\.(?<minor>\d+)\.\d+\+)?", RegexOptions.CultureInvariant, 250)]
    private static partial Regex DistTag();

    [GeneratedRegex(@"^(?:\d+:)?(\d+(?:\.\d+)?)", RegexOptions.CultureInvariant, 250)]
    private static partial Regex Branch();

    private static bool IsModular(string version) => version.Contains("module", StringComparison.Ordinal);

    private static string UpstreamBranch(string version) => Branch().Match(version).Groups[1].Value;

    // ---- Libraries and upstream projects ----

    private static Finding ByRanges(Platform platform, string? version, List<Statement> statements)
    {
        if (string.IsNullOrWhiteSpace(version)) return Result(Verdict.InsufficientData, Reason.VersionIncomplete, statements[0]);
        Finding? outside = null, unknown = null;
        foreach (var s in statements)
        {
            var ranges = s.Ranges ?? [];
            switch (platform.Kind == PlatformKind.Library ? EvaluateLibrary(platform.Scheme, version, ranges) : RangeEvaluator.Evaluate(version, ranges))
            {
                case RangeMatch.Affected:
                    var fix = ranges.FirstOrDefault(r => r.Status == AffectedStatus.Affected && Contains(platform, version, r) == true)?.Fixed;
                    return new(Verdict.Vulnerable, Reason.InsideRange, fix is "*" ? null : fix, null, s.Source, s.DataDate);
                // The name a Windows program registers may belong to another product, or its version may be numbered differently.
                case RangeMatch.Outside when platform.Kind == PlatformKind.Windows: outside ??= Result(Verdict.InsufficientData, Reason.NameMatchOnly, s); break;
                case RangeMatch.Outside: outside ??= Result(Verdict.NotAffected, Reason.OutsideRanges, s); break;
                default: unknown ??= Result(Verdict.InsufficientData, Reason.VersionUnreadable, s); break;
            }
        }

        return unknown ?? outside!;
    }

    private static bool? Contains(Platform platform, string version, VersionRange r) =>
        platform.Kind == PlatformKind.Library ? RangeEvaluator.Contains(platform.Scheme, version, r) : RangeEvaluator.Contains(version, r);

    /// <summary>OSV lists every affected range of the package, so outside all of them means not affected.</summary>
    private static RangeMatch EvaluateLibrary(VersionScheme scheme, string version, IReadOnlyList<VersionRange> ranges)
    {
        var results = ranges.Select(r => RangeEvaluator.Contains(scheme, version, r)).ToList();
        return results.Contains(true) ? RangeMatch.Affected
            : results.Count == 0 || results.Contains(null) ? RangeMatch.Undetermined
            : RangeMatch.Outside;
    }

    private static Finding Result(Verdict verdict, Reason reason, Statement s) =>
        new(verdict, reason, s.FixedVersion, s.Pocket, s.Source, s.DataDate);

    // ---- Package as a whole ----

    /// <summary>
    /// Combines the findings of every known vulnerability of a package. One vulnerable is enough; NotAffected needs all of them.
    /// </summary>
    public static Finding Summarize(Platform platform, IReadOnlyCollection<Finding> findings)
    {
        if (findings.Count == 0) return new(Verdict.InsufficientData, Reason.PackageUnknown);
        if (findings.FirstOrDefault(f => f.Verdict == Verdict.Vulnerable) is { } vulnerable) return vulnerable;
        // A version the user can complete is the most useful reason to show.
        var unknown = findings.Where(f => f.Verdict == Verdict.InsufficientData).ToList();
        if (unknown.Count > 0) return unknown.FirstOrDefault(f => f.Reason is Reason.VersionIncomplete or Reason.VersionUnreadable) ?? unknown[0];
        var first = findings.First();
        // The local Red Hat data only lists published fixes, so flaws without a fix would go unnoticed.
        return platform.Kind == PlatformKind.RedHat ? first with { Verdict = Verdict.InsufficientData, Reason = Reason.UnfixedNotPublished } : first;
    }
}
