using CentinelaCVE.Core.Versioning;

namespace CentinelaCVE.Core.Tests;

public class CoreTests
{
    [Theory]
    [InlineData("CVE-2024-6387", "CVE-2024-6387")]
    [InlineData(" cve-1999-0001 ", "CVE-1999-0001")]
    [InlineData("CVE-2026-162201", "CVE-2026-162201")]
    public void ParsesCveIds(string text, string expected)
    {
        Assert.True(CveId.TryParse(text, out var id));
        Assert.Equal(expected, id.ToString());
        Assert.Equal(id, CveId.FromKey(id.Key));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("CVE-24-6387")]
    [InlineData("CVE-2024-1")]
    [InlineData("CVE-2024-6387; DROP TABLE Cve")]
    [InlineData("CVE-2024-+387")]
    public void RejectsBadCveIds(string? text) => Assert.False(CveId.TryParse(text, out _));

    [Theory]
    [InlineData(9.0, false, Severity.Critical)]
    [InlineData(9.0, true, Severity.High)]
    [InlineData(6.9, false, Severity.Medium)]
    [InlineData(0.0, false, Severity.None)]
    [InlineData(11.0, false, Severity.Unknown)]
    [InlineData(null, false, Severity.Unknown)]
    public void MapsSeverity(double? score, bool v2, Severity expected) => Assert.Equal(expected, SeverityScale.FromScore(score, v2));

    [Fact]
    public void PriorityIsKevThenEpssThenCvss()
    {
        var kev = new Priority(true, 0.01, 5);
        var epss = new Priority(false, 0.99, 7);
        var cvss = new Priority(false, 0.5, 10);
        var lowCvss = new Priority(false, 0.5, 4);
        Assert.Equal([kev, epss, cvss, lowCvss], new[] { lowCvss, cvss, kev, epss }.OrderDescending());
    }

    private static VersionRange R(string? from, string? fixedIn, string? last, string? type = "custom",
        AffectedStatus status = AffectedStatus.Affected, AffectedStatus def = AffectedStatus.Unaffected) =>
        new("v", "p", null, type, from, fixedIn, last, status, def);

    [Theory]
    [InlineData("8.5p1", RangeMatch.Affected)]
    [InlineData("9.7p1", RangeMatch.Affected)]
    [InlineData("9.8p1", RangeMatch.Outside)]
    [InlineData("8.4p1", RangeMatch.Outside)]
    [InlineData("desconocida", RangeMatch.Undetermined)]
    public void PlacesVersionInRange(string version, RangeMatch expected) =>
        Assert.Equal(expected, RangeEvaluator.Evaluate(version, [R("8.5p1", null, "9.7p1")]));

    [Fact]
    public void NoUsableDataIsNeverOutside()
    {
        Assert.Equal(RangeMatch.Undetermined, RangeEvaluator.Evaluate("1.0", []));
        Assert.Equal(RangeMatch.Undetermined, RangeEvaluator.Evaluate("1.0", [R(null, null, null)]));
        Assert.Equal(RangeMatch.Undetermined, RangeEvaluator.Evaluate("1.0", [R("0", "2.0", null, "git")]));
        Assert.Equal(RangeMatch.Undetermined, RangeEvaluator.Evaluate("1.0", [R("0:1.0-1.el9", "*", null, "rpm", AffectedStatus.Unaffected, AffectedStatus.Affected)]));
        Assert.Equal(RangeMatch.Undetermined, RangeEvaluator.Evaluate("abc", [R("0", "*", null)]));
    }

    [Fact]
    public void WholeProductDeclaredUnaffectedIsOutside() =>
        Assert.Equal(RangeMatch.Outside, RangeEvaluator.Evaluate("1.0", [R(null, null, null, null, AffectedStatus.Unaffected)]));

    [Fact]
    public void UnaffectedRangesUseDefaultStatus()
    {
        VersionRange[] ranges = [R("2.0", "*", null, "semver", AffectedStatus.Unaffected, AffectedStatus.Affected)];
        Assert.Equal(RangeMatch.Affected, RangeEvaluator.Evaluate("1.9.0", ranges));
        Assert.Equal(RangeMatch.Outside, RangeEvaluator.Evaluate("2.1.0", ranges));
    }

    [Fact]
    public void OneUnreadableRangeBlocksOutside() =>
        Assert.Equal(RangeMatch.Undetermined, RangeEvaluator.Evaluate("5.0", [R("1.0", "2.0", null), R("SP2", "SP3", null)]));
}
