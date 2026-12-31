using System.Text;
using CentinelaCVE.Core;
using CentinelaCVE.Core.Verdicts;
using CentinelaCVE.Infrastructure.Checks;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Inventory;
using CentinelaCVE.Infrastructure.Settings;
using CentinelaCVE.Infrastructure.Sources;
using Microsoft.EntityFrameworkCore;

namespace CentinelaCVE.Infrastructure.Tests;

public sealed class InventoryTests : IDisposable
{
    private readonly TestEnvironment _env = new();
    private readonly FixedClock _clock = new(new DateTime(2026, 5, 10, 12, 0, 0));
    private readonly PlatformSources _platforms;
    private readonly InventoryStore _store;

    public InventoryTests()
    {
        _platforms = new PlatformSources(_env.Http, _env.Paths, new SettingsStore(_env.Database), _clock);
        _store = new InventoryStore(_env.Database, new VulnerabilityChecker(_env.Database), _platforms, new SettingsStore(_env.Database), _clock);
    }

    public void Dispose() => _env.Dispose();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static Platform P(string id) => Platform.Find(id)!;
    private static ImportResult Import(string text, string name = "f") => InventoryImport.Read(new MemoryStream(Encoding.UTF8.GetBytes(text)), name);

    private const string Status = """
        Package: openssh-server
        Status: install ok installed
        Architecture: amd64
        Source: openssh
        Version: 1:9.2p1-2
        Description: server
         Version: not a field

        Package: libdevmapper1.02.1
        Status: install ok installed
        Architecture: amd64
        Source: lvm2 (2.03.16-2)
        Version: 2:1.02.185-2

        Package: gone
        Status: deinstall ok config-files
        Version: 1.0-1

        Package: linux-image-6.1.0-18-amd64
        Status: install ok installed
        Source: linux-signed-amd64 (6.1.76+1)
        Version: 6.1.76-1

        Package: bash
        Status: install ok installed
        Version: 5.2.15-2+b7
        """;

    [Fact]
    public void ReadsDpkgWithTheVersionOfTheSource()
    {
        var packages = LocalScanner.ReadDpkg(new StringReader(Status), P("debian:12")).ToList();
        Assert.Equal(
        [
            ("openssh-server", "1:9.2p1-2", "openssh", "1:9.2p1-2"),
            ("libdevmapper1.02.1", "2:1.02.185-2", "lvm2", "2.03.16-2"),
            ("linux-image-6.1.0-18-amd64", "6.1.76-1", "linux", "6.1.76-1"),
            ("bash", "5.2.15-2+b7", "bash", "5.2.15-2"),
        ], packages.Select(p => (p.Name, p.Version!, p.SourceName!, p.SourceVersion!)));
    }

    [Fact]
    public async Task ScansAFolderWithoutRunningAnything()
    {
        var root = Path.Combine(_env.Paths.Root, "root");
        Directory.CreateDirectory(Path.Combine(root, "etc"));
        Directory.CreateDirectory(Path.Combine(root, "var/lib/dpkg"));
        await File.WriteAllTextAsync(Path.Combine(root, "etc/os-release"), "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"", Ct);
        await File.WriteAllTextAsync(Path.Combine(root, "var/lib/dpkg/status"), Status, Ct);
        var scan = await new LocalScanner(root, _ => throw new InvalidOperationException()).ScanAsync(null, Ct);
        Assert.Equal(("debian:12", "Debian GNU/Linux 12 (bookworm)", 4), (scan.Platform.Id, scan.System, scan.Packages.Count));
    }

    [Fact]
    public async Task ReadsRpmWhenThereIsNoDpkg()
    {
        var scan = await new LocalScanner(Path.Combine(_env.Paths.Root, "none"), _ => Task.FromResult<string?>("openssl|1:3.0.7-24.el9|x86_64\ngpg-pubkey|0:fd431d51-4ae0493b|(none)\nbash|0:5.1.8-6.el9|x86_64\n")).ScanAsync(null, Ct);
        Assert.Equal(["openssl", "bash"], scan.Packages.Select(p => p.Name));
        await Assert.ThrowsAsync<InvalidDataException>(() => new LocalScanner(Path.Combine(_env.Paths.Root, "none"), _ => Task.FromResult<string?>(null)).ScanAsync(null, Ct));
    }

    [Theory]
    [InlineData("Mozilla Firefox (x64 es-ES)", "128.0", "Mozilla Firefox", "128.0")]
    [InlineData("7-Zip 24.08 (x64)", "24.08", "7-Zip", "24.08")]
    [InlineData("Python 3.12.1 (64-bit)", "3.12.1150.0", "Python", "3.12.1")]
    [InlineData("Notepad++ (64-bit x64)", "8.6.2", "Notepad++", "8.6.2")]
    [InlineData("Git", "2.47.1", "Git", "2.47.1")]
    [InlineData("Microsoft Visual Studio 2022", null, "Microsoft Visual Studio 2022", null)]
    [InlineData("(x64)", "1", "(x64)", "1")]
    public void ReadsTheNameOfAWindowsProgram(string display, string? version, string name, string? expected) =>
        Assert.Equal(new PackageInfo(name, expected, Platform.Windows), WindowsPrograms.Read(display, version));

    [Fact]
    public void SkipsWindowsEntriesWithoutAName() => Assert.Null(WindowsPrograms.Read(" ", "1"));

    [Fact]
    public void ReadsCsvAsSpreadsheetsWriteIt()
    {
        var r = Import("\uFEFFEmpresa;Equipo;Sistema;Paquete;Versión\r\nTaller;srv-1;Ubuntu 22.04;openssh-server;1:8.9p1-3ubuntu0.7\r\nTaller;srv-1;PyPI;Django;3.2.0\r\n;pc;Windows 11;\"Foo; Bar\";1\r\nTaller;;x;y;1\r\n;;;;\r\n");
        Assert.Equal(1, r.Skipped);
        Assert.Equal([("Taller", "srv-1", "ubuntu:22.04"), (null, "pc", "unknown")], r.Assets.Select(a => (a.Company, a.Name, a.Platform.Id)));
        Assert.Equal(["ubuntu:22.04", "osv:PyPI"], r.Assets[0].Packages.Select(p => p.Platform.Id));
        Assert.Equal("Foo; Bar", r.Assets[1].Packages.Single().Name);
    }

    [Theory]
    [InlineData("")]
    [InlineData("a,b\n1,2\n")]
    [InlineData("equipo,paquete\n,\n")]
    [InlineData("""{"bomFormat":"SPDX"}""")]
    [InlineData("""{"bomFormat":"CycloneDX","components":[]}""")]
    [InlineData("""<bom xmlns="http://example.org"/>""")]
    public void RejectsUnusableFiles(string text) => Assert.Throws<InvalidDataException>(() => Import(text));

    [Fact]
    public void RejectsXmlEntities() => Assert.Throws<System.Xml.XmlException>(() =>
        Import("""<!DOCTYPE bom [<!ENTITY x SYSTEM "file:///etc/passwd">]><bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components><component type="library"><name>&x;</name></component></components></bom>"""));

    [Fact]
    public void ReadsCycloneDxJsonAndXmlAlike()
    {
        var json = Import("""
            {"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container","name":"tienda"}},"components":[
             {"type":"library","name":"log4j-core","version":"2.14.1","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1","components":[{"type":"library","name":"nested","version":"1"}]},
             {"type":"library","name":"libdevmapper1.02.1","purl":"pkg:deb/debian/libdevmapper1.02.1@2%3A1.02.185-2?distro=debian-12&upstream=lvm2%402.03.16-2"},
             {"type":"library","name":"openssl","purl":"pkg:rpm/redhat/openssl@3.0.7-24.el9?epoch=1&distro=rhel-9.4"},
             {"type":"file","name":"/etc/passwd"},{"type":"library"}]}
            """, "x.json");
        var asset = Assert.Single(json.Assets);
        Assert.Equal(("tienda", 1, "debian:12"), (asset.Name, json.Skipped, asset.Platform.Id));
        Assert.Equal(["org.apache.logging.log4j:log4j-core", "nested", "libdevmapper1.02.1", "openssl"], asset.Packages.Select(p => p.Name));
        Assert.Equal(("lvm2", "2.03.16-2"), (asset.Packages[2].SourceName, asset.Packages[2].SourceVersion));
        Assert.Equal("1:3.0.7-24.el9", asset.Packages[3].Version);

        var xml = Import("""
            <?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components>
            <component type="library"><name>django</name><version>3.2.0</version><purl>pkg:pypi/django@3.2.0</purl></component></components></bom>
            """, "web.cdx.xml");
        Assert.Equal(("web.cdx", "osv:PyPI"), (xml.Assets[0].Name, xml.Assets[0].Packages.Single().Platform.Id));
    }

    private async Task LoadDebianAsync()
    {
        await _env.Database.InitializeAsync(Ct);
        await using var connection = await _env.Database.OpenCatalogConnectionAsync(Ct);
        DistroTables.Replace(connection, "debian", "bookworm",
        [
            (new CveId(2024, 6387).Key, "openssh", StatementKind.FixedIn, "1:9.2p1-2+deb12u3", null),
            (new CveId(2010, 2526).Key, "lvm2", StatementKind.FixedIn, "2.02.66-3", null),
            (new CveId(2026, 1).Key, "bash", StatementKind.Undetermined, null, null),
        ], [("openssh-server", "openssh", VersionOrigin.Source)]);
        await using var writer = new CatalogWriter(connection);
        writer.Upsert([CveListParser.Parse(TestEnvironment.Fixture("CVE-2024-6387.json"))!]);
        await using var db = _env.Database.OpenCatalog();
        db.Sources.AddRange(new[] { "debian", "debian-packages:bookworm" }.Select(s => new SourceState { Source = s, LastSuccessAt = _clock.Now, DataDate = _clock.Now }));
        await db.SaveChangesAsync(Ct);
    }

    private ImportedAsset Scan(string status = Status) =>
        new(null, "pc", "Debian 12", P("debian:12"), [.. LocalScanner.ReadDpkg(new StringReader(status), P("debian:12"))]);

    [Fact]
    public async Task EvaluatesAComputer()
    {
        await LoadDebianAsync();
        var id = await _store.SaveAsync(Scan(), AssetOrigin.Scan, Ct);
        await _store.EvaluateAsync(ct: Ct);
        var detail = (await _store.GetAssetAsync(id, Ct))!;
        var verdicts = detail.Components.ToDictionary(c => c.Name, c => (c.Verdict, c.Reason));
        Assert.Equal((Verdict.Vulnerable, Reason.OlderThanFix), verdicts["openssh-server"]);
        Assert.Equal((Verdict.NotAffected, Reason.HasFix), verdicts["libdevmapper1.02.1"]);
        Assert.Equal((Verdict.InsufficientData, Reason.Undetermined), verdicts["bash"]);
        Assert.Equal((Verdict.InsufficientData, Reason.PackageUnknown), verdicts["linux-image-6.1.0-18-amd64"]);
        var finding = Assert.Single(detail.Findings);
        Assert.Equal(("CVE-2024-6387", "openssh", Severity.High, "1:9.2p1-2+deb12u3"), (finding.Name, finding.Package, finding.Severity, finding.FixedVersion));

        var asset = Assert.Single(await _store.GetAssetsAsync(Ct));
        Assert.Equal((4, 1, 1), (asset.Components, asset.Vulnerable, asset.Review));
        var summary = await _store.GetSummaryAsync(Ct);
        Assert.Equal((1, 1, 0, 0, 1), (summary.Assets, summary.AffectedAssets, summary.CriticalCves, summary.KevCves, summary.Review));
        Assert.Equal("pc", Assert.Single(summary.First).AssetName);
        Assert.Contains("debian", await _platforms.GetIdsAsync(Ct));
    }

    [Fact]
    public async Task ScanningAgainReplacesAndPatchesDisappear()
    {
        await LoadDebianAsync();
        var first = await _store.SaveAsync(Scan(), AssetOrigin.Scan, Ct);
        await _store.EvaluateAsync(first, ct: Ct);
        var second = await _store.SaveAsync(Scan(Status.Replace("1:9.2p1-2", "1:9.2p1-2+deb12u3")) with { Name = "renamed" }, AssetOrigin.Scan, Ct);
        await _store.EvaluateAsync(second, ct: Ct);
        Assert.Equal(first, second);
        Assert.Empty((await _store.GetAssetAsync(second, Ct))!.Findings);
        Assert.Equal(4, Assert.Single(await _store.GetAssetsAsync(Ct)).Components);
    }

    [Fact]
    public async Task MissingDataIsReportedPerPlatformAndNeverSafe()
    {
        await _env.Database.InitializeAsync(Ct);
        var id = await _store.SaveAsync(Scan(), AssetOrigin.Scan, Ct);
        await _store.EvaluateAsync(id, ct: Ct);
        var detail = (await _store.GetAssetAsync(id, Ct))!;
        Assert.Equal(["debian:12"], detail.MissingPlatforms.Select(p => p.Id));
        Assert.All(detail.Components, c => Assert.Equal(Verdict.InsufficientData, c.Verdict));
    }

    [Fact]
    public async Task DeletingAComputerLeavesNothingBehind()
    {
        await LoadDebianAsync();
        var id = await _store.SaveAsync(Scan() with { Company = "Taller" }, AssetOrigin.Manual, Ct);
        await _store.EvaluateAsync(id, ct: Ct);
        await _store.DeleteAssetAsync(id, Ct);
        await using var db = _env.Database.OpenUser();
        Assert.Equal((0, 0, 0, 0), (await db.Assets.CountAsync(Ct), await db.Components.CountAsync(Ct), await db.Findings.CountAsync(Ct), await db.Companies.CountAsync(Ct)));
    }

    [Fact]
    public async Task InventoryNeverReachesTheNetwork()
    {
        await LoadDebianAsync();
        var id = await _store.SaveAsync(Scan(), AssetOrigin.Scan, Ct);
        await _store.EvaluateAsync(id, ct: Ct);
        await _store.AddComponentAsync(id, new PackageInfo("django", "3.2", P("osv:PyPI")), Ct);
        await _store.EvaluateAsync(ct: Ct);
        Assert.Empty(_env.Server.Requests);
    }
}
