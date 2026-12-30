using CentinelaCVE.Core.Inventory;
using CentinelaCVE.Core.Verdicts;

namespace CentinelaCVE.Core.Tests;

public class InventoryTests
{
    [Theory]
    [InlineData("ID=ubuntu\nVERSION_ID=\"22.04\"", "ubuntu:22.04")]
    [InlineData("ID=debian\nVERSION_ID=\"12\"", "debian:12")]
    [InlineData("ID=kali\nID_LIKE=debian\nVERSION_ID=\"2026.4\"", "kali")]
    [InlineData("ID=\"rhel\"\nVERSION_ID=\"9.4\"", "rhel:9")]
    [InlineData("ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"22\"", "unknown")]
    [InlineData("ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"", "unknown")]
    [InlineData("ID=ubuntu\nVERSION_ID=\"23.10\"", "unknown")]
    [InlineData("", "unknown")]
    public void DetectsOnlyPlatformsWithTheirOwnAdvisories(string osRelease, string expected) =>
        Assert.Equal(expected, SystemPlatform.Detect(SystemPlatform.ParseOsRelease(osRelease)).Id);

    [Theory]
    [InlineData("pkg:pypi/django@3.2.0", "osv:PyPI", "django", "3.2.0")]
    [InlineData("pkg:npm/%40angular/core@17.0.1", "osv:npm", "@angular/core", "17.0.1")]
    [InlineData("pkg:npm/@angular/core", "osv:npm", "@angular/core", null)]
    [InlineData("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar", "osv:Maven", "org.apache.logging.log4j:log4j-core", "2.14.1")]
    [InlineData("pkg:golang/github.com/gin-gonic/gin@v1.9.0#sub/path", "osv:Go", "github.com/gin-gonic/gin", "v1.9.0")]
    [InlineData("pkg:deb/debian/openssh-server@1%3A9.2p1-2?arch=amd64&distro=debian-12", "debian:12", "openssh-server", "1:9.2p1-2")]
    [InlineData("pkg:deb/ubuntu/curl@7.81.0-1ubuntu1.14?distro=ubuntu-22.04", "ubuntu:22.04", "curl", "7.81.0-1ubuntu1.14")]
    [InlineData("pkg:rpm/redhat/openssl@3.0.7-24.el9?epoch=1&distro=rhel-9.4", "rhel:9", "openssl", "3.0.7-24.el9")]
    [InlineData("pkg:deb/debian/curl@1", "unknown", "curl", "1")]
    public void ResolvesPackageUrls(string text, string platform, string name, string? version)
    {
        var purl = PackageUrl.Parse(text)!;
        var resolved = purl.Resolve()!.Value;
        Assert.Equal((platform, name, version), (resolved.Platform.Id, resolved.Name, purl.Version));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("https://example.org")]
    [InlineData("pkg:")]
    [InlineData("pkg:npm")]
    public void RejectsOtherText(string? text) => Assert.Null(PackageUrl.Parse(text));

    [Fact]
    public void UnknownTypesHaveNoPlatform() => Assert.Null(PackageUrl.Parse("pkg:docker/nginx@1")!.Resolve());
}
