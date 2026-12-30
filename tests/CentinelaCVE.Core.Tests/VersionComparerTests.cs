using CentinelaCVE.Core.Versioning;

namespace CentinelaCVE.Core.Tests;

public class VersionComparerTests
{
    [Theory]
    [InlineData("1.0", "1.0", 0)]
    [InlineData("1.10", "1.9", 1)]
    [InlineData("1:1.0", "2.0", 1)]
    [InlineData("1.0~rc1", "1.0", -1)]
    [InlineData("1.0~~", "1.0~", -1)]
    [InlineData("1.0+b1", "1.0", 1)]
    [InlineData("1.0a", "1.0+", -1)]
    [InlineData("1.0-1", "1.0", 1)]
    [InlineData("0:1.0-0", "1.0", 0)]
    [InlineData("1.001", "1.1", 0)]
    [InlineData("1:8.9p1-3ubuntu0.7", "1:8.9p1-3ubuntu0.10", -1)]
    [InlineData("1:9.2p1-2+deb12u3", "1:9.2p1-2", 1)]
    [InlineData("99999999999999999999.1", "99999999999999999998.9", 1)]
    public void Dpkg(string a, string b, int expected) => Check(VersionScheme.Dpkg, a, b, expected);

    // Vectors from rpm's own rpmvercmp test suite.
    [Theory]
    [InlineData("1.0", "1.0", 0)]
    [InlineData("2.0.1a", "2.0.1", 1)]
    [InlineData("5.5p10", "5.5p1", 1)]
    [InlineData("10xyz", "10.1xyz", -1)]
    [InlineData("xyz10", "xyz10.1", -1)]
    [InlineData("xyz.4", "8", -1)]
    [InlineData("5.5p2", "5.6p1", -1)]
    [InlineData("6.0.rc1", "6.0", 1)]
    [InlineData("10b2", "10a1", 1)]
    [InlineData("1.0010", "1.9", 1)]
    [InlineData("1.05", "1.5", 0)]
    [InlineData("2_0", "2.0", 0)]
    [InlineData("a+", "a_", 0)]
    [InlineData("1.0~rc1", "1.0", -1)]
    [InlineData("1.0~rc1~git123", "1.0~rc1", -1)]
    [InlineData("1.0^", "1.0", 1)]
    [InlineData("1.0^git1", "1.01", -1)]
    [InlineData("1.0^20160101", "1.0.1", -1)]
    [InlineData("1.0~rc1^git1", "1.0~rc1", 1)]
    [InlineData("0:8.7p1-38.el9_4.1", "8.7p1-38.el9", 1)]
    [InlineData("1:1.0-1", "2.0-1", 1)]
    [InlineData("8.7p1", "8.7p1-38.el9", 0)]
    public void Rpm(string a, string b, int expected) => Check(VersionScheme.Rpm, a, b, expected);

    [Theory]
    [InlineData("1.0.0-alpha", "1.0.0-alpha.1", -1)]
    [InlineData("1.0.0-alpha.1", "1.0.0-alpha.beta", -1)]
    [InlineData("1.0.0-beta.2", "1.0.0-beta.11", -1)]
    [InlineData("1.0.0-rc.1", "1.0.0", -1)]
    [InlineData("1.0.0+build1", "1.0.0+build2", 0)]
    [InlineData("v1.10.0", "1.9.9", 1)]
    [InlineData("1.2", "1.2.0", 0)]
    public void SemVer(string a, string b, int expected) => Check(VersionScheme.SemVer, a, b, expected);

    [Theory]
    [InlineData("1.0.dev1", "1.0a1", -1)]
    [InlineData("1.0a1.dev1", "1.0a1", -1)]
    [InlineData("1.0a2", "1.0b1", -1)]
    [InlineData("1.0rc1", "1.0", -1)]
    [InlineData("1.0c1", "1.0rc1", 0)]
    [InlineData("1.0.post1", "1.0", 1)]
    [InlineData("1.0.post1.dev1", "1.0.post1", -1)]
    [InlineData("1.0-1", "1.0.post1", 0)]
    [InlineData("1!1.0", "2.0", 1)]
    [InlineData("1.0", "1.0.0", 0)]
    [InlineData("1.0+local", "1.0", 1)]
    [InlineData("1.0+a.1", "1.0+a.b", 1)]
    public void Pep440(string a, string b, int expected) => Check(VersionScheme.Pep440, a, b, expected);

    [Theory]
    [InlineData("9.6p1", "9.7p1", -1)]
    [InlineData("9.8p1", "9.8", 1)]
    [InlineData("1.0.2k", "1.0.2u", -1)]
    [InlineData("1.0.2", "1.0.2a", -1)]
    [InlineData("10.0", "9.9", 1)]
    public void Generic(string a, string b, int expected) => Check(VersionScheme.Generic, a, b, expected);

    [Theory]
    [InlineData(VersionScheme.Generic, "1.0rc1", "1.0")]
    [InlineData(VersionScheme.Generic, "1.0rc1", "1.0beta2")]
    [InlineData(VersionScheme.Generic, "SP3", "1.0")]
    [InlineData(VersionScheme.Generic, "n/a", "1.0")]
    [InlineData(VersionScheme.SemVer, "1.0.0.4", "1.0")]
    [InlineData(VersionScheme.Dpkg, "x:1", "1")]
    [InlineData(VersionScheme.Unknown, "1", "2")]
    [InlineData(VersionScheme.Dpkg, "", "1")]
    public void RefusesToGuess(VersionScheme scheme, string a, string b)
    {
        Assert.Null(VersionComparers.Compare(scheme, a, b));
        Assert.Null(VersionComparers.Compare(scheme, b, a));
    }

    private static void Check(VersionScheme scheme, string a, string b, int expected)
    {
        Assert.Equal(expected, VersionComparers.Compare(scheme, a, b));
        Assert.Equal(-expected, VersionComparers.Compare(scheme, b, a));
    }
}
