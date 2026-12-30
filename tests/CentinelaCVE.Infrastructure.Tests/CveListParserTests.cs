using System.Text;
using CentinelaCVE.Core;
using CentinelaCVE.Core.Versioning;
using CentinelaCVE.Infrastructure.Sources;

namespace CentinelaCVE.Infrastructure.Tests;

public class CveListParserTests
{
    [Fact]
    public void ReadsRealOpenSshRecord()
    {
        var r = CveListParser.Parse(TestEnvironment.Fixture("CVE-2024-6387.json"))!;
        Assert.Equal("CVE-2024-6387", r.Id.ToString());
        Assert.Equal(8.1, r.BestScore!.Score);
        Assert.Equal(Severity.High, r.BestScore.Severity);
        Assert.Equal("redhat", r.BestScore.Source);
        var upstream = r.Ranges.Where(x => x.Package == "OpenSSH").ToList();
        Assert.Contains(upstream, x => x is { Introduced: "8.5p1", LastAffected: "9.7p1", Status: AffectedStatus.Affected });
        Assert.Equal(RangeMatch.Affected, RangeEvaluator.Evaluate("9.6p1", upstream));
        Assert.Equal(RangeMatch.Outside, RangeEvaluator.Evaluate("9.8p1", upstream));
        Assert.All(r.References, x => Assert.StartsWith("http", x.Url));
    }

    [Theory]
    [InlineData("CVE-2021-44228.json", 10.0)]
    [InlineData("CVE-2024-3094.json", 10.0)]
    public void ReadsRealCriticalRecords(string file, double score)
    {
        var r = CveListParser.Parse(TestEnvironment.Fixture(file))!;
        Assert.Equal(score, r.BestScore!.Score);
        Assert.Equal(Severity.Critical, r.BestScore.Severity);
        Assert.NotEmpty(r.Ranges);
    }

    [Fact]
    public void DropsUnsafeLinks() =>
        Assert.Equal(["https://example.org/a"], CveListParser.Parse(TestEnvironment.Record("CVE-2026-1000"))!.References.Select(r => r.Url));

    [Fact]
    public void RejectedRecordsKeepTheReason()
    {
        var r = CveListParser.Parse(TestEnvironment.Record("CVE-2026-1000", state: "REJECTED"))!;
        Assert.True(r.IsRejected);
        Assert.Equal("Duplicate", r.Description);
    }

    [Fact]
    public void AppliesStatusChangesInsideARange()
    {
        var r = CveListParser.Parse(TestEnvironment.Record("CVE-2026-1000", versions:
            """{"version":"1.0","lessThan":"3.0","status":"affected","versionType":"semver","changes":[{"at":"1.5","status":"unaffected"}]}"""))!;
        Assert.Equal(RangeMatch.Affected, RangeEvaluator.Evaluate("1.4.0", r.Ranges));
        Assert.Equal(RangeMatch.Outside, RangeEvaluator.Evaluate("1.5.0", r.Ranges));
    }

    [Fact]
    public void GitHashesLeaveTheProductWithoutComparableVersions()
    {
        var r = CveListParser.Parse(TestEnvironment.Record("CVE-2026-1000", versions: """{"version":"1da177e4","lessThan":"abc","status":"affected","versionType":"git"}"""))!;
        var range = Assert.Single(r.Ranges);
        Assert.Null(range.Introduced);
        Assert.Equal(RangeMatch.Undetermined, RangeEvaluator.Evaluate("6.1", r.Ranges));
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("[]")]
    [InlineData("""{"cveMetadata":{"cveId":"../../etc"},"containers":{"cna":{}}}""")]
    [InlineData("""{"cveMetadata":"x","containers":[]}""")]
    public void IgnoresForeignDocuments(string json) => Assert.Null(CveListParser.Parse(Encoding.UTF8.GetBytes(json)));

    [Fact]
    public void ToleratesWrongTypes()
    {
        const string json = """{"cveMetadata":{"cveId":"CVE-2026-1000","datePublished":7},"containers":{"cna":{"title":3,"descriptions":{},"affected":[1,{"product":[]}],"metrics":[{"cvssV3_1":{"baseScore":"9"}},{"cvssV3_1":{"baseScore":99}}],"references":[null]},"adp":{}}}""";
        var r = CveListParser.Parse(Encoding.UTF8.GetBytes(json))!;
        Assert.Null(r.BestScore);
        Assert.Empty(r.Ranges);
    }
}
