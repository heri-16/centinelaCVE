using System.Text;
using System.Text.Json;
using CentinelaCVE.Core;
using CentinelaCVE.Core.Verdicts;
using CentinelaCVE.Infrastructure.Checks;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Settings;
using CentinelaCVE.Infrastructure.Sources;
using CentinelaCVE.Infrastructure.Sync;
using Microsoft.EntityFrameworkCore;

namespace CentinelaCVE.Infrastructure.Tests;

/// <summary>From the published files to the verdict, with trimmed copies of the real data.</summary>
public sealed class CheckTests : IDisposable
{
    private const string Osv = "https://osv-vulnerabilities.storage.googleapis.com";
    private const string Tracker = "https://security-tracker.debian.org/tracker/data/json";
    private static readonly CveId RegreSshion = new(2024, 6387);

    private readonly TestEnvironment _env = new();
    private readonly FixedClock _clock = new(new DateTime(2026, 5, 10, 12, 0, 0));
    private readonly VulnerabilityChecker _checker;
    private readonly PlatformSources _platforms;

    public CheckTests()
    {
        _checker = new VulnerabilityChecker(_env.Database);
        _platforms = new PlatformSources(_env.Http, _env.Paths, new SettingsStore(_env.Database), _clock);
    }

    public void Dispose() => _env.Dispose();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static Platform P(string id) => Platform.Find(id)!;

    private async Task<SyncOutcome> SyncAsync(string platform)
    {
        await _env.Database.InitializeAsync(Ct);
        return await new SyncService(_env.Database, _env.Paths, _clock).RunAsync(_platforms.CreateFor(P(platform)), null, Ct);
    }

    private async Task LoadUbuntuAsync()
    {
        _env.Server.Serve("https://security-metadata.canonical.com/oval/com.ubuntu.jammy.cve.oval.xml.bz2", TestEnvironment.Fixture("ubuntu-jammy.oval.xml.bz2"));
        Assert.Equal(SyncOutcome.Completed, await SyncAsync("ubuntu:22.04"));
        await AddCvesAsync();
    }

    private async Task AddCvesAsync()
    {
        await using var connection = await _env.Database.OpenCatalogConnectionAsync(Ct);
        await using var writer = new CatalogWriter(connection);
        writer.Upsert(new[] { "CVE-2024-6387.json", "CVE-2021-44228.json" }.Select(f => CveListParser.Parse(TestEnvironment.Fixture(f))!));
    }

    private async Task LoadDebianAsync(string platform = "debian:12", string release = "bookworm")
    {
        _env.Server.Serve(Tracker, TestEnvironment.Fixture("debian-tracker.json"));
        using var gz = new MemoryStream();
        using (var z = new System.IO.Compression.GZipStream(gz, System.IO.Compression.CompressionMode.Compress, true))
            z.Write("Package: openssh-server\nSource: openssh\nVersion: 1\n\nPackage: libcurl4\nSource: curl\n\nPackage: curl\n\nPackage: ssh-extra\nSource: openssh (1:9.2p1-2)\nVersion: 5:1.0\n\nPackage: openssh-client\nSource: openssh (1:9.2p1-2)\nVersion: 1:9.2p1-2+b7\n"u8);
        _env.Server.Serve($"https://deb.debian.org/debian/dists/{release}/main/binary-amd64/Packages.gz", gz.ToArray());
        Assert.Equal(SyncOutcome.Completed, await SyncAsync(platform));
    }

    private void ServeOsv(string database, string changes, params (string, byte[])[] files)
    {
        var folder = $"{Osv}/{Uri.EscapeDataString(database)}";
        _env.Server.Serve(folder + "/modified_id.csv", changes);
        _env.Server.Serve(folder + "/all.zip", TestEnvironment.Zip(files));
    }

    private async Task LoadRedHatAsync()
    {
        ServeOsv("Red Hat", "2026-05-01T00:00:00Z,RHSA-2024:4312\n", ("RHSA-2024:4312.json", TestEnvironment.Fixture("RHSA-2024_4312.json")), ("RHSA-2024:4340.json", TestEnvironment.Fixture("RHSA-2024_4340.json")));
        Assert.Equal(SyncOutcome.Completed, await SyncAsync("rhel:9"));
    }

    [Theory]
    [InlineData("1:8.9p1-3ubuntu0.10", Verdict.NotAffected)]
    [InlineData("1:8.9p1-3ubuntu0.7", Verdict.Vulnerable)]
    [InlineData("8.9p1", Verdict.InsufficientData)]
    public async Task UbuntuFindsTheSourceOfABinaryPackage(string version, Verdict expected)
    {
        await LoadUbuntuAsync();
        var r = await _checker.CheckAsync(P("ubuntu:22.04"), "openssh-server", version, RegreSshion, Ct);
        Assert.Equal(expected, r.Overall.Verdict);
        Assert.Equal("1:8.9p1-3ubuntu0.10", r.Overall.FixedVersion);
        Assert.Equal("openssh", r.TrackedAs);
        Assert.Equal(new DateTime(2026, 12, 30), r.Overall.DataDate!.Value.Date);
    }

    [Fact]
    public async Task ExplainsBackports()
    {
        await LoadUbuntuAsync();
        var r = await _checker.CheckAsync(P("ubuntu:22.04"), "openssh-server", "1:8.9p1-3ubuntu0.10", RegreSshion, Ct);
        Assert.Equal("8.9p1", r.Backport!.Upstream);
    }

    [Fact]
    public async Task UbuntuKernelProAndPendingWording()
    {
        await LoadUbuntuAsync();
        var kernel = await _checker.CheckAsync(P("ubuntu:22.04"), "linux-oem-5.17", "5.17.0-1003.3", new CveId(2022, 1836), Ct);
        Assert.Equal(Verdict.Vulnerable, kernel.Overall.Verdict);
        var pending = await _checker.CheckAsync(P("ubuntu:22.04"), "cadaver", "0.24+dfsg-2", new CveId(2012, 1148), Ct);
        Assert.Equal((Verdict.InsufficientData, Reason.MaybeAffected), (pending.Overall.Verdict, pending.Overall.Reason));
        Assert.True(pending.CanAskOnline);
    }

    [Fact]
    public async Task UnknownUbuntuWordingFailsInsteadOfLosingData()
    {
        var oval = """<d xmlns="x"><definition><reference source="CVE" ref_id="CVE-2024-1000"/>""" + string.Concat(Enumerable.Repeat("""<criterion comment="something new"/>""", 30)) + "</definition></d>";
        using var stream = new MemoryStream();
        using (var bz = new SharpCompress.Compressors.BZip2.BZip2Stream(stream, SharpCompress.Compressors.CompressionMode.Compress, false)) bz.Write(Encoding.UTF8.GetBytes(oval));
        _env.Server.Serve("https://security-metadata.canonical.com/oval/com.ubuntu.jammy.cve.oval.xml.bz2", stream.ToArray());
        Assert.Equal(SyncOutcome.CompletedWithErrors, await SyncAsync("ubuntu:22.04"));
        await using var db = _env.Database.OpenCatalog();
        Assert.Equal(SyncErrorKind.InvalidData, (await db.Sources.SingleAsync(Ct)).LastError);
    }

    [Theory]
    [InlineData("openssh-server", "1:9.2p1-2+deb12u3", "CVE-2024-6387", Verdict.NotAffected, Reason.HasFix)]
    [InlineData("openssh-server", "1:9.2p1-2", "CVE-2024-6387", Verdict.Vulnerable, Reason.OlderThanFix)]
    [InlineData("ssh-extra", "5:1.0-1", "CVE-2024-6387", Verdict.InsufficientData, Reason.BinaryVersion)]
    [InlineData("openssh-client", "1:9.2p1-2+b7", "CVE-2024-6387", Verdict.Vulnerable, Reason.OlderThanFix)]
    [InlineData("libcurl4", "7.88.1-10", "CVE-2026-10536", Verdict.Vulnerable, Reason.NoFixAvailable)]
    [InlineData("curl", "7.88.1-10", "CVE-2024-2379", Verdict.InsufficientData, Reason.Unimportant)]
    [InlineData("curl", "7.88.1-10", "CVE-2010-3842", Verdict.NotAffected, Reason.DeclaredNotAffected)]
    [InlineData("curl", "7.88.1-10", "CVE-2024-6387", Verdict.InsufficientData, Reason.NoRecord)]
    [InlineData("nginx", "1.22.1-9", null, Verdict.InsufficientData, Reason.PackageUnknown)]
    public async Task Debian(string package, string version, string? cve, Verdict verdict, Reason reason)
    {
        await LoadDebianAsync();
        CveId? id = CveId.TryParse(cve, out var c) ? c : null;
        var r = await _checker.CheckAsync(P("debian:12"), package, version, id, Ct);
        Assert.Equal((verdict, reason), (r.Overall.Verdict, r.Overall.Reason));
    }

    [Fact]
    public async Task KaliUsesDebianTestingOnlyForUnmodifiedPackages()
    {
        await LoadDebianAsync("kali", "forky");
        Assert.Equal(Verdict.NotAffected, (await _checker.CheckAsync(P("kali"), "openssh-server", "1:10.6p2-2", RegreSshion, Ct)).Overall.Verdict);
        Assert.Equal(Reason.ModifiedByKali, (await _checker.CheckAsync(P("kali"), "openssh-server", "1:10.6p2-2kali1", RegreSshion, Ct)).Overall.Reason);
    }

    [Theory]
    [InlineData("8.7p1-38.el9_4.1", Verdict.NotAffected)]
    [InlineData("8.7p1-38.el9", Verdict.Vulnerable)]
    [InlineData("8.7p1-30.el9_2.4", Verdict.NotAffected)]
    [InlineData("8.7p1-30.el9_2.3", Verdict.Vulnerable)]
    public async Task RedHatErrata(string version, Verdict expected)
    {
        await LoadRedHatAsync();
        Assert.Equal(expected, (await _checker.CheckAsync(P("rhel:9"), "openssh-server", version, RegreSshion, Ct)).Overall.Verdict);
    }

    [Fact]
    public async Task OnlineLookupCompletesRedHatWithoutRevealingThePackage()
    {
        await LoadRedHatAsync();
        var before = await _checker.CheckAsync(P("rhel:8"), "openssh-server", "8.0p1-19.el8_9", RegreSshion, Ct);
        Assert.Equal((Verdict.InsufficientData, true), (before.Overall.Verdict, before.CanAskOnline));

        const string vex = "https://security.access.redhat.com/data/csaf/v2/vex/2024/cve-2024-6387.json";
        _env.Server.Serve(vex, TestEnvironment.Fixture("redhat-vex-CVE-2024-6387.json"));
        _env.Server.Requests.Clear();
        await new OnlineLookup(_env.Http, _env.Database, _clock).FetchAsync(P("rhel:8"), RegreSshion, Ct);
        Assert.Equal([vex], _env.Server.Requests);

        var after = await _checker.CheckAsync(P("rhel:8"), "openssh-server", "8.0p1-19.el8_9", RegreSshion, Ct);
        Assert.Equal((Verdict.NotAffected, Reason.DeclaredNotAffected), (after.Overall.Verdict, after.Overall.Reason));
        Assert.Equal(_clock.Now, after.Overall.DataDate);
        Assert.Equal("online:redhat", after.Overall.Source);
        // Errata still decide where they exist.
        Assert.Equal(Verdict.Vulnerable, (await _checker.CheckAsync(P("rhel:9"), "openssh-server", "8.7p1-34.el9", RegreSshion, Ct)).Overall.Verdict);
    }

    [Fact]
    public void ReadsUbuntuCvePage()
    {
        using var doc = JsonDocument.Parse(TestEnvironment.Fixture("ubuntu-CVE-2024-6387.json"));
        var rows = OnlineLookup.ReadUbuntu(doc.RootElement).ToList();
        Assert.Contains(new("focal", "openssh", StatementKind.NotAffected, null, null), rows);
        Assert.Contains(new("noble", "openssh", StatementKind.FixedIn, "1:9.6p1-3ubuntu13.3", null), rows);
        Assert.DoesNotContain(rows, r => r.Release == "upstream");
    }

    [Theory]
    [InlineData("2.14.1", Verdict.Vulnerable)]
    [InlineData("2.17.1", Verdict.NotAffected)]
    [InlineData("dos", Verdict.InsufficientData)]
    public async Task MavenLog4Shell(string version, Verdict expected)
    {
        ServeOsv("Maven", "2026-05-01T00:00:00Z,GHSA-jfh8-c2jp-5v3q\n", ("GHSA-jfh8-c2jp-5v3q.json", TestEnvironment.Fixture("GHSA-jfh8-c2jp-5v3q.json")));
        Assert.Equal(SyncOutcome.Completed, await SyncAsync("osv:Maven"));
        var r = await _checker.CheckAsync(P("osv:Maven"), "org.apache.logging.log4j:log4j-core", version, null, Ct);
        Assert.Equal(expected, r.Overall.Verdict);
        Assert.Equal("CVE-2021-44228", Assert.Single(r.Items).Name);
        if (expected == Verdict.Vulnerable) Assert.Equal("2.15.0", r.Overall.FixedVersion);
    }

    private static byte[] Py(string id, string fixedIn, string extra = "") => Encoding.UTF8.GetBytes(
        $$"""{"id":"{{id}}","summary":"S"{{extra}},"affected":[{"package":{"ecosystem":"PyPI","name":"My_Pkg"},"ranges":[{"type":"GIT","events":[{"introduced":"0"}]},{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"{{fixedIn}}"}]}]}]}""");

    [Fact]
    public async Task OsvAppliesChangesAndWithdrawals()
    {
        ServeOsv("PyPI", "2026-05-01T00:00:00Z,PYSEC-1\n", ("PYSEC-1.json", Py("PYSEC-1", "2.0")), ("PYSEC-2.json", Py("PYSEC-2", "3.0")), ("MAL-1.json", Py("MAL-1", "9.0")));
        Assert.Equal(SyncOutcome.Completed, await SyncAsync("osv:PyPI"));
        var r = await _checker.CheckAsync(P("osv:PyPI"), "my.pkg", "1.0", null, Ct);
        Assert.Equal(["PYSEC-1", "PYSEC-2"], r.Items.Select(i => i.Name).Order());

        _env.Server.Requests.Clear();
        _env.Server.Serve(Osv + "/PyPI/modified_id.csv", "2026-05-02T00:00:00.5Z,PYSEC-1\n2026-05-02T00:00:00Z,PYSEC-2\n2026-05-02T00:00:00Z,MAL-2\n2026-05-01T00:00:00Z,PYSEC-1\n");
        _env.Server.Serve(Osv + "/PyPI/PYSEC-1.json", Py("PYSEC-1", "1.0"));
        _env.Server.Serve(Osv + "/PyPI/PYSEC-2.json", Py("PYSEC-2", "3.0", ",\"withdrawn\":\"2026-05-02T00:00:00Z\""));
        Assert.Equal(SyncOutcome.Completed, await SyncAsync("osv:PyPI"));
        Assert.Equal(3, _env.Server.Requests.Count);
        r = await _checker.CheckAsync(P("osv:PyPI"), "my-pkg", "1.0", null, Ct);
        Assert.Equal("PYSEC-1", Assert.Single(r.Items).Name);
        Assert.Equal(Verdict.NotAffected, r.Overall.Verdict);
    }

    [Fact]
    public async Task MissingPlatformDataIsNamedAndNeverSafe()
    {
        await _env.Database.InitializeAsync(Ct);
        var r = await _checker.CheckAsync(P("debian:12"), "openssh", "1", null, Ct);
        Assert.Equal((Verdict.InsufficientData, Reason.PlatformDataMissing), (r.Overall.Verdict, r.Overall.Reason));
        Assert.Equal(["debian", "debian-packages:bookworm"], r.MissingSources);
    }

    [Fact]
    public async Task UpstreamUsesTheCveListOnlyWhenComparable()
    {
        await _env.Database.InitializeAsync(Ct);
        await AddCvesAsync();
        await using (var db = _env.Database.OpenCatalog())
        {
            db.Sources.Add(new SourceState { Source = SourceIds.CveList, LastSuccessAt = _clock.Now });
            await db.SaveChangesAsync(Ct);
        }

        Assert.Equal(Verdict.Vulnerable, (await _checker.CheckAsync(Platform.Upstream, "OpenSSH", "9.6p1", null, Ct)).Overall.Verdict);
        Assert.Equal(Verdict.NotAffected, (await _checker.CheckAsync(Platform.Upstream, "OpenSSH", "9.8p1", null, Ct)).Overall.Verdict);
        Assert.Equal(Verdict.InsufficientData, (await _checker.CheckAsync(Platform.Upstream, "OpenSSH", "1:8.9p1-3ubuntu0.10", null, Ct)).Overall.Verdict);
        // On Windows a match by name can warn, but never reassure.
        Assert.Equal(Verdict.Vulnerable, (await _checker.CheckAsync(Platform.Windows, "OpenSSH", "9.6p1", null, Ct)).Overall.Verdict);
        var windows = (await _checker.CheckAsync(Platform.Windows, "OpenSSH", "9.8p1", null, Ct)).Overall;
        Assert.Equal((Verdict.InsufficientData, Reason.NameMatchOnly), (windows.Verdict, windows.Reason));
        Assert.Equal(Verdict.Vulnerable, (await _checker.CheckAsync(Platform.Upstream, "openssh", "9.6p1", RegreSshion, Ct)).Overall.Verdict);
        Assert.Equal(Reason.NoRecord, (await _checker.CheckAsync(Platform.Upstream, "ssh", "9.8p1", RegreSshion, Ct)).Overall.Reason);
        Assert.Equal(Verdict.InsufficientData, (await _checker.CheckAsync(Platform.Upstream, "\" OR *", "1", null, Ct)).Overall.Verdict);
    }

    [Fact]
    public async Task ChosenPlatformsJoinEverySync()
    {
        await _env.Database.InitializeAsync(Ct);
        foreach (var id in new[] { "kali", "debian:12", "kali", "unknown" }) await _platforms.EnableAsync(P(id), Ct);
        Assert.Equal([.. SourceIds.Core, "debian", "debian-packages:forky", "debian-packages:bookworm"], await _platforms.GetIdsAsync(Ct));
        Assert.Equal(7, (await _platforms.CreateAsync(Ct)).Count);
    }
}
