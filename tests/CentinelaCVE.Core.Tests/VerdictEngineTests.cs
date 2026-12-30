using CentinelaCVE.Core.Verdicts;

namespace CentinelaCVE.Core.Tests;

public class VerdictEngineTests
{
    private static readonly Platform Jammy = Platform.Find("ubuntu:22.04")!;
    private static readonly Platform Debian = Platform.Find("debian:12")!;
    private static readonly Platform Kali = Platform.Find("kali")!;
    private static readonly Platform Rhel9 = Platform.Find("rhel:9")!;
    private static readonly Platform Rhel8 = Platform.Find("rhel:8")!;
    private static readonly Platform PyPi = Platform.Find("osv:PyPI")!;
    private static readonly Platform Maven = Platform.Find("osv:Maven")!;

    private static Statement Fix(string version, string? pocket = null) => new("s", null, StatementKind.FixedIn, version, pocket);
    private static Statement Says(StatementKind kind) => new("s", null, kind);
    private static VersionRange R(string? from, string? fixedIn, string? last = null) =>
        new(null, null, "p", null, from, fixedIn, last, AffectedStatus.Affected, AffectedStatus.Unknown);
    private static Statement Ranges(params VersionRange[] ranges) => new("s", null, StatementKind.Ranges, Ranges: ranges);

    private static void Check(Verdict verdict, Reason reason, Finding f)
    {
        Assert.Equal(reason, f.Reason);
        Assert.Equal(verdict, f.Verdict);
    }

    [Theory]
    [InlineData("1:8.9p1-3ubuntu0.10", Verdict.NotAffected, Reason.HasFix)] // backport: upstream fixed it in 9.8p1
    [InlineData("1:8.9p1-3ubuntu0.11", Verdict.NotAffected, Reason.HasFix)]
    [InlineData("1:8.9p1-3ubuntu0.7", Verdict.Vulnerable, Reason.OlderThanFix)] // as text, "0.7" is after "0.10"
    [InlineData("8.9p1", Verdict.InsufficientData, Reason.VersionIncomplete)]
    [InlineData("8.9p1-3ubuntu0.10", Verdict.InsufficientData, Reason.VersionIncomplete)]
    [InlineData("1:8.9p1", Verdict.InsufficientData, Reason.VersionIncomplete)]
    [InlineData("", Verdict.InsufficientData, Reason.VersionIncomplete)]
    [InlineData(null, Verdict.InsufficientData, Reason.VersionIncomplete)]
    [InlineData("1:última-1", Verdict.InsufficientData, Reason.VersionUnreadable)]
    public void UbuntuBackports(string? version, Verdict verdict, Reason reason) =>
        Check(verdict, reason, VerdictEngine.Evaluate(Jammy, version, [Fix("1:8.9p1-3ubuntu0.10")]));

    [Theory]
    [InlineData("2:1.02.185-2", "2.03.16-2", VersionOrigin.OwnNumbering, Reason.BinaryVersion)]
    [InlineData("2:1.02.175-2.1ubuntu4", "2.03.11-2.1ubuntu5", VersionOrigin.Unverified, Reason.BinaryVersion)]
    [InlineData("1:2.38.1-5", "2.38.1-6", VersionOrigin.Unverified, Reason.BinaryVersion)]
    [InlineData("1:8.9p1-3ubuntu0.10", "1:8.9p1-3ubuntu0.10", VersionOrigin.Unverified, Reason.HasFix)]
    [InlineData("1:7.7+26", "1:7.7+24-1", VersionOrigin.Installed, Reason.HasFix)]
    [InlineData("", "1:7.7+24-1", VersionOrigin.Installed, Reason.VersionIncomplete)]
    [InlineData("0:3.0.2-0ubuntu1.1", "3.0.2-0ubuntu1.2", VersionOrigin.Unverified, Reason.OlderThanFix)]
    public void BinariesWithTheirOwnNumberingAreNotCompared(string version, string fix, VersionOrigin origin, Reason reason) =>
        Assert.Equal(reason, VerdictEngine.Evaluate(Jammy, version, [Fix(fix)], origin).Reason);

    [Theory]
    [InlineData(StatementKind.Affected, Verdict.Vulnerable, Reason.NoFixAvailable)]
    [InlineData(StatementKind.MaybeAffected, Verdict.InsufficientData, Reason.MaybeAffected)]
    [InlineData(StatementKind.Undetermined, Verdict.InsufficientData, Reason.Undetermined)]
    [InlineData(StatementKind.Unimportant, Verdict.InsufficientData, Reason.Unimportant)]
    [InlineData(StatementKind.NotAffected, Verdict.NotAffected, Reason.DeclaredNotAffected)]
    public void StatementsWithoutAFix(StatementKind kind, Verdict verdict, Reason reason) =>
        Check(verdict, reason, VerdictEngine.Evaluate(Debian, "1.0-1", [Says(kind)]));

    [Fact]
    public void SilenceIsNeverSafe()
    {
        foreach (var platform in Platform.All)
            Assert.Equal(Verdict.InsufficientData, VerdictEngine.Evaluate(platform, "1.0-1", []).Verdict);
        Check(Verdict.InsufficientData, Reason.PlatformUnknown, VerdictEngine.Evaluate(Platform.Unknown, "1.0", [Fix("0.1")]));
        Check(Verdict.InsufficientData, Reason.PackageUnknown, VerdictEngine.Summarize(Jammy, []));
    }

    [Fact]
    public void ContradictionsAreNotSafe() =>
        Check(Verdict.Vulnerable, Reason.NoFixAvailable, VerdictEngine.Evaluate(Debian, "1.0-1", [Says(StatementKind.NotAffected), Says(StatementKind.Affected)]));

    [Fact]
    public void ProFixIsOfferedWhenTheArchiveHasNone()
    {
        var f = VerdictEngine.Evaluate(Jammy, "1.2-4", [Fix("1.2-4ubuntu0.22.04.1~esm5", "esm-apps")]);
        Check(Verdict.Vulnerable, Reason.OlderThanFix, f);
        Assert.Equal("esm-apps", f.Pocket);
    }

    [Theory]
    [InlineData("1:10.0p1-1kali1", Verdict.InsufficientData, Reason.ModifiedByKali)]
    [InlineData("1:10.6p2-2", Verdict.NotAffected, Reason.HasFix)]
    [InlineData("1:9.6p1-1", Verdict.Vulnerable, Reason.OlderThanFix)]
    public void KaliOnlyUsesDebianForUnmodifiedPackages(string version, Verdict verdict, Reason reason) =>
        Check(verdict, reason, VerdictEngine.Evaluate(Kali, version, [Fix("1:9.7p1-7")]));

    [Theory]
    [InlineData("8.7p1-38.el9_4.1", Verdict.NotAffected, Reason.HasFix)]
    [InlineData("0:8.7p1-43.el9", Verdict.NotAffected, Reason.HasFix)]
    [InlineData("8.7p1-38.el9", Verdict.Vulnerable, Reason.OlderThanFix)]
    [InlineData("8.7p1-30.el9_2.4", Verdict.NotAffected, Reason.HasFix)] // fixed in its own extended stream
    [InlineData("8.7p1-30.el9_2.1", Verdict.Vulnerable, Reason.OlderThanFix)]
    [InlineData("8.7p1", Verdict.InsufficientData, Reason.VersionIncomplete)]
    [InlineData("8.0p1-19.el8_9", Verdict.InsufficientData, Reason.OtherRelease)]
    public void RedHatStreams(string version, Verdict verdict, Reason reason) =>
        Check(verdict, reason, VerdictEngine.Evaluate(Rhel9, version, [Fix("0:8.7p1-38.el9_4.1"), Fix("0:8.7p1-30.el9_2.4", "eus")]));

    [Fact]
    public void RedHatHiddenEpochIsNotIgnored() =>
        Check(Verdict.InsufficientData, Reason.VersionIncomplete, VerdictEngine.Evaluate(Rhel9, "3.0.7-27.el9", [Fix("1:3.0.7-25.el9_3")]));

    [Fact]
    public void RedHatRepeatedAdvisoriesAreNotGuessed()
    {
        Statement[] fixes = [Fix("0:1.0-5.el9"), Fix("0:1.0-9.el9")];
        Check(Verdict.InsufficientData, Reason.SeveralFixes, VerdictEngine.Evaluate(Rhel9, "1.0-7.el9", fixes));
        Check(Verdict.NotAffected, Reason.HasFix, VerdictEngine.Evaluate(Rhel9, "1.0-9.el9", fixes));
        Check(Verdict.Vulnerable, Reason.OlderThanFix, VerdictEngine.Evaluate(Rhel9, "1.0-4.el9", fixes));
    }

    [Theory]
    [InlineData("1:18.19.1-1.module+el8.9.0+21388+22892fb9", Verdict.NotAffected, Reason.HasFix)]
    [InlineData("1:18.18.0-1.module+el8.9.0+1+a", Verdict.InsufficientData, Reason.OtherModuleStream)]
    [InlineData("1:16.20.2-3.module+el8.9.0+1+a", Verdict.Vulnerable, Reason.OlderThanFix)]
    [InlineData("1:20.1.0-1.module+el8.9.0+1+a", Verdict.InsufficientData, Reason.OtherModuleStream)]
    public void RedHatModulesCompareWithinTheirStream(string version, Verdict verdict, Reason reason) =>
        Check(verdict, reason, VerdictEngine.Evaluate(Rhel8, version,
            [Fix("1:18.19.1-1.module+el8.9.0+21388+22892fb9"), Fix("1:16.20.2-4.module+el8.9.0+21536+8fdee1fb")]));

    [Fact]
    public void RedHatSummaryNeverClaimsNotAffected()
    {
        var ok = VerdictEngine.Evaluate(Rhel9, "2.0-1.el9", [Fix("0:1.0-1.el9")]);
        Check(Verdict.InsufficientData, Reason.UnfixedNotPublished, VerdictEngine.Summarize(Rhel9, [ok]));
        Check(Verdict.NotAffected, Reason.HasFix, VerdictEngine.Summarize(Jammy, [ok]));
        Assert.Equal(Verdict.InsufficientData, VerdictEngine.Summarize(Jammy, [ok, new(Verdict.InsufficientData, Reason.MaybeAffected)]).Verdict);
        Assert.Equal(Verdict.Vulnerable, VerdictEngine.Summarize(Jammy, [ok, new(Verdict.InsufficientData, Reason.MaybeAffected), new(Verdict.Vulnerable, Reason.OlderThanFix)]).Verdict);
    }

    [Theory]
    [InlineData("4.2.1", Verdict.Vulnerable, "4.2.5")]
    [InlineData("4.2.5", Verdict.NotAffected, null)]
    [InlineData("4.2.5rc1", Verdict.Vulnerable, "4.2.5")]
    [InlineData("3.2.9", Verdict.NotAffected, null)]
    [InlineData("0.9", Verdict.NotAffected, null)]
    [InlineData("cuatro", Verdict.InsufficientData, null)]
    public void PythonLibraries(string version, Verdict verdict, string? fixedIn)
    {
        var f = VerdictEngine.Evaluate(PyPi, version, [Ranges(R("4.2", "4.2.5"), R("3.0", "3.2.9"))]);
        Assert.Equal(verdict, f.Verdict);
        Assert.Equal(fixedIn, f.FixedVersion);
    }

    [Theory]
    [InlineData("2.14.1", Verdict.Vulnerable)]
    [InlineData("2.17.1", Verdict.NotAffected)]
    [InlineData("2.12.2", Verdict.NotAffected)]
    [InlineData("2.0-beta9", Verdict.InsufficientData)]
    public void Log4Shell(string version, Verdict verdict) =>
        Assert.Equal(verdict, VerdictEngine.Evaluate(Maven, version, [Ranges(R("2.13.0", "2.15.0"), R("2.4", "2.12.2"), R("2.0-beta9", "2.3.1"))]).Verdict);

    [Fact]
    public void AnAdvisoryWithoutReadableRangesBlocksNotAffected()
    {
        Assert.Equal(Verdict.InsufficientData, VerdictEngine.Evaluate(PyPi, "9.0", [Ranges(R("1.0", "2.0")), Ranges(R(null, null))]).Verdict);
        Assert.Equal(Verdict.Vulnerable, VerdictEngine.Evaluate(PyPi, "9.0", [Ranges(R("0", "*")), Ranges(R(null, null))]).Verdict);
    }
}
