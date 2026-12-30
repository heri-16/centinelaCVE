using System.IO.Compression;
using System.Net;
using System.Text;
using CentinelaCVE.Core;
using CentinelaCVE.Core.Versioning;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Queries;
using CentinelaCVE.Infrastructure.Sources;
using CentinelaCVE.Infrastructure.Sync;
using Microsoft.EntityFrameworkCore;

namespace CentinelaCVE.Infrastructure.Tests;

public sealed class SyncTests : IDisposable
{
    private const string Repo = "https://github.com/CVEProject/cvelistV5/releases/download";
    private const string Api = "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest";
    private const string Raw = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves";
    private const string KevUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    private const string EpssUrl = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";
    private const string ExploitUrl = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv";

    private readonly TestEnvironment _env = new();
    private readonly FixedClock _clock = new(new DateTime(2026, 5, 10, 12, 0, 0));
    private readonly CatalogQueries _queries;

    public SyncTests() => _queries = new CatalogQueries(_env.Database);

    public void Dispose() => _env.Dispose();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private Runner Service(params ISource[] sources) => new(new SyncService(_env.Database, _env.Paths, _clock), sources);

    private sealed record Runner(SyncService Sync, ISource[] Sources)
    {
        public Task<SyncOutcome> RunAsync(IProgress<SyncProgress>? progress, CancellationToken ct) => Sync.RunAsync(Sources, progress, ct);
    }

    private CveListSource CveList => new(_env.Http, _env.Paths, _clock);

    private void ServeRelease(string tag, string day, string deltaName, (string, byte[])[] full, (string, byte[])[] delta)
    {
        string fullUrl = $"{Repo}/{tag}/{day}_all_CVEs_at_midnight.zip.zip", deltaUrl = $"{Repo}/{tag}/{deltaName}.zip";
        _env.Server.Serve(Api, $$"""{"tag_name":"{{tag}}","assets":[{"browser_download_url":"{{fullUrl}}"},{"browser_download_url":"{{deltaUrl}}"},{"browser_download_url":"https://evil.example/_all_CVEs_at_midnight"}]}""");
        _env.Server.Serve(fullUrl, TestEnvironment.Zip(("cves.zip", TestEnvironment.Zip(full))));
        _env.Server.Serve(deltaUrl, TestEnvironment.Zip(delta));
    }

    private async Task<SourceState> StateAsync(string id)
    {
        await using var db = _env.Database.OpenCatalog();
        return await db.Sources.AsNoTracking().SingleAsync(s => s.Source == id, Ct);
    }

    private async Task BaselineAsync()
    {
        await _env.Database.InitializeAsync(Ct);
        ServeRelease("cve_2026-05-10_1100Z", "2026-05-10", "2026-05-10_delta_CVEs_at_1100Z",
            [("cves/2024/CVE-2024-6387.json", TestEnvironment.Fixture("CVE-2024-6387.json")), ("cves/2021/CVE-2021-44228.json", TestEnvironment.Fixture("CVE-2021-44228.json")),
             ("cves/CVE-2026-1000.json", TestEnvironment.Record("CVE-2026-1000", title: "Antes")), ("cves/delta.json", "[]"u8.ToArray())],
            [("deltaCves/CVE-2026-1000.json", TestEnvironment.Record("CVE-2026-1000", title: "Después"))]);
        Assert.Equal(SyncOutcome.Completed, await Service(CveList).RunAsync(null, Ct));
    }

    [Fact]
    public async Task FirstRunImportsBaselineAndTodaysDelta()
    {
        await BaselineAsync();
        Assert.Equal(3, (await _queries.GetSummaryAsync(Ct)).Cves);
        Assert.Equal("Después", (await _queries.GetDetailAsync(new CveId(2026, 1000), Ct))!.Cve.Title);
        Assert.Equal(new DateTime(2026, 5, 10, 11, 0, 0), (await StateAsync(SourceIds.CveList)).DataDate);
        Assert.Empty(Directory.GetFiles(_env.Paths.Downloads));
    }

    [Fact]
    public async Task ReplacingARecordLeavesNoStaleRowsOrIndexTerms()
    {
        await BaselineAsync();
        await using var connection = await _env.Database.OpenCatalogConnectionAsync(Ct);
        await using (var writer = new CatalogWriter(connection))
            writer.Upsert([CveListParser.Parse(TestEnvironment.Record("CVE-2026-1000", product: "Gadget"))!]);
        Assert.Empty((await _queries.SearchAsync(new("Widget"), Ct)).Hits);
        Assert.Single((await _queries.SearchAsync(new("Gadget"), Ct)).Hits);
        Assert.Single((await _queries.GetDetailAsync(new CveId(2026, 1000), Ct))!.Ranges);
    }

    [Fact]
    public async Task SameDayChangesAreFetchedOneByOne()
    {
        await BaselineAsync();
        _env.Server.Requests.Clear();
        // The second entry was already applied, so CVE-2026-9999 must not be requested.
        _env.Server.Serve(Raw + "/deltaLog.json", """[{"fetchTime":"2026-05-10T11:30:00.000Z","new":[{"cveId":"CVE-2026-2000"}],"updated":[{"cveId":"../../x"}]},{"fetchTime":"2026-05-10T10:59:00.000Z","new":[{"cveId":"CVE-2026-9999"}]}]""");
        _env.Server.Serve(Raw + "/2026/2xxx/CVE-2026-2000.json", TestEnvironment.Record("CVE-2026-2000"));
        Assert.Equal(SyncOutcome.Completed, await Service(CveList).RunAsync(null, Ct));
        Assert.NotNull(await _queries.GetDetailAsync(new CveId(2026, 2000), Ct));
        Assert.Equal(2, _env.Server.Requests.Count);
        Assert.Equal(new DateTime(2026, 5, 10, 11, 30, 0), (await StateAsync(SourceIds.CveList)).DataDate);
    }

    [Fact]
    public async Task MissedDaysUseEndOfDayDeltas()
    {
        await BaselineAsync();
        _clock.Now = new DateTime(2026, 5, 12, 9, 0, 0);
        foreach (var d in new[] { "2026-05-10", "2026-05-11" })
            _env.Server.Serve($"{Repo}/cve_{d}_at_end_of_day/{d}_delta_CVEs_at_end_of_day.zip", TestEnvironment.Zip(($"deltaCves/CVE-2026-30{d[^2..]}.json", TestEnvironment.Record("CVE-2026-30" + d[^2..]))));
        _env.Server.Serve(Raw + "/deltaLog.json", "[]");
        Assert.Equal(SyncOutcome.Completed, await Service(CveList).RunAsync(null, Ct));
        Assert.Equal(5, (await _queries.GetSummaryAsync(Ct)).Cves);
        Assert.Equal(new DateTime(2026, 5, 12), (await StateAsync(SourceIds.CveList)).DataDate);
    }

    [Fact]
    public async Task FailureMidwayKeepsTheDaysAlreadyApplied()
    {
        await BaselineAsync();
        _clock.Now = new DateTime(2026, 5, 13, 9, 0, 0);
        _env.Server.Serve($"{Repo}/cve_2026-05-10_at_end_of_day/2026-05-10_delta_CVEs_at_end_of_day.zip", TestEnvironment.Zip(("CVE-2026-3000.json", TestEnvironment.Record("CVE-2026-3000"))));
        Assert.Equal(SyncOutcome.CompletedWithErrors, await Service(CveList).RunAsync(null, Ct));
        var state = await StateAsync(SourceIds.CveList);
        Assert.Equal(new DateTime(2026, 5, 11), state.DataDate);
        Assert.Equal(SyncErrorKind.Network, state.LastError);
    }

    [Fact]
    public async Task BrokenArchiveIsReportedAndDeleted()
    {
        await _env.Database.InitializeAsync(Ct);
        ServeRelease("cve_2026-05-10_1100Z", "2026-05-10", "2026-05-10_delta_CVEs_at_1100Z", [("CVE-2026-1.json", "no json"u8.ToArray())], []);
        _env.Server.Serve($"{Repo}/cve_2026-05-10_1100Z/2026-05-10_all_CVEs_at_midnight.zip.zip", "not a zip");
        Assert.Equal(SyncOutcome.CompletedWithErrors, await Service(CveList).RunAsync(null, Ct));
        var state = await StateAsync(SourceIds.CveList);
        Assert.Equal(SyncErrorKind.InvalidData, state.LastError);
        Assert.Null(state.Cursor);
        Assert.Empty(Directory.GetFiles(_env.Paths.Downloads));
    }

    [Fact]
    public async Task ResumesPartialDownloads()
    {
        var data = Enumerable.Range(0, 5000).Select(i => (byte)i).ToArray();
        _env.Server.Serve("https://example.org/f", data);
        var path = Path.Combine(_env.Paths.Downloads, "f");
        await File.WriteAllBytesAsync(path + ".part", data[..1234], Ct);
        await _env.Http.DownloadAsync("https://example.org/f", path, 10_000, null, Ct);
        Assert.Equal(data, await File.ReadAllBytesAsync(path, Ct));
    }

    [Fact]
    public async Task RefusesPlainHttpAndOversizedBodies()
    {
        await Assert.ThrowsAsync<ArgumentException>(() => _env.Http.GetAsync("http://example.org/f", 10, ct: Ct));
        _env.Server.Serve("https://example.org/f", new byte[100]);
        await Assert.ThrowsAsync<InvalidDataException>(() => _env.Http.GetAsync("https://example.org/f", 10, ct: Ct));
    }

    [Fact]
    public async Task SnapshotSourcesFeedPriorityAndDetail()
    {
        await BaselineAsync();
        ServeSnapshots();
        ISource[] all = [new KevSource(_env.Http), new EpssSource(_env.Http), new ExploitDbSource(_env.Http)];
        Assert.Equal(SyncOutcome.Completed, await Service(all).RunAsync(null, Ct));

        var hits = (await _queries.SearchAsync(new(), Ct)).Hits;
        Assert.Equal(["CVE-2021-44228", "CVE-2024-6387", "CVE-2026-1000"], hits.Select(h => h.Id.ToString()));
        Assert.True(hits[0].IsKev);
        Assert.Equal(["CVE-2021-44228"], (await _queries.SearchAsync(new(OnlyKev: true), Ct)).Hits.Select(h => h.Id.ToString()));

        var detail = (await _queries.GetDetailAsync(new CveId(2024, 6387), Ct))!;
        Assert.Equal(0.99543, detail.Epss!.Score);
        Assert.Null(detail.Kev);
        Assert.Equal("OpenSSH, \"regreSSHion\"", Assert.Single(detail.Exploits).Title);
        Assert.Equal(new DateTime(2026, 5, 9, 12, 0, 20), (await StateAsync(SourceIds.Epss)).DataDate);

        // Unchanged feeds answer 304 and keep both data and date.
        Assert.Equal(SyncOutcome.Completed, await Service(all).RunAsync(null, Ct));
        Assert.Equal(1, (await _queries.GetSummaryAsync(Ct)).Kev);
        Assert.NotNull((await StateAsync(SourceIds.Kev)).DataDate);
    }

    private void ServeSnapshots()
    {
        _env.Server.Serve(KevUrl, """{"dateReleased":"2026-05-10T10:00:00Z","vulnerabilities":[{"cveID":"CVE-2021-44228","vulnerabilityName":"Log4Shell","dateAdded":"2021-12-10","dueDate":"2021-12-24","requiredAction":"Patch","knownRansomwareCampaignUse":"Known"},{"cveID":"bad"}]}""", "\"k1\"");
        using var gz = new MemoryStream();
        using (var z = new GZipStream(gz, CompressionMode.Compress, true))
            z.Write(Encoding.UTF8.GetBytes("#model_version:v1,score_date:2026-05-09T12:00:20Z\ncve,epss,percentile\nCVE-2024-6387,0.99543,0.99945\nCVE-2026-1000,0.001,0.1\nCVE-2021-44228,7,1\n"));
        _env.Server.Serve(EpssUrl, gz.ToArray(), "\"e1\"");
        _env.Server.Serve(ExploitUrl, "id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url\n"
            + "52269,exploits/x.c,\"OpenSSH, \"\"regreSSHion\"\"\",2025-04-22,A,remote,linux,,2025-04-22,2025-04-22,0,CVE-2024-6387;OSVDB-1,,,,,\n", "\"x1\"");
    }

    [Fact]
    public async Task OneFailingSourceDoesNotStopOthersOrLoseData()
    {
        await BaselineAsync();
        ServeSnapshots();
        await Service(new KevSource(_env.Http)).RunAsync(null, Ct);
        _env.Server.Serve(KevUrl, """{"vulnerabilities":[]}""", "\"k2\"");
        _env.Server.Routes[ExploitUrl] = _ => new(HttpStatusCode.TooManyRequests);
        Assert.Equal(SyncOutcome.CompletedWithErrors, await Service(new KevSource(_env.Http), new ExploitDbSource(_env.Http), new EpssSource(_env.Http)).RunAsync(null, Ct));
        Assert.Equal(1, (await _queries.GetSummaryAsync(Ct)).Kev);
        Assert.Equal(SyncErrorKind.InvalidData, (await StateAsync(SourceIds.Kev)).LastError);
        Assert.Equal(SyncErrorKind.RateLimited, (await StateAsync(SourceIds.ExploitDb)).LastError);
        Assert.Equal(SyncErrorKind.None, (await StateAsync(SourceIds.Epss)).LastError);
    }

    [Fact]
    public async Task OnlyOneSyncRunsAtATime()
    {
        await _env.Database.InitializeAsync(Ct);
        await using (new FileStream(_env.Paths.SyncLock, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
            Assert.Equal(SyncOutcome.AlreadyRunning, await Service().RunAsync(null, Ct));
        Assert.Equal(SyncOutcome.Completed, await Service().RunAsync(null, Ct));
    }

    [Theory]
    [InlineData("9.6p1", RangeMatch.Affected)]
    [InlineData("9.8p1", null)]
    [InlineData("8.9p1-3ubuntu0.10", RangeMatch.Undetermined)]
    public async Task VersionFilterComparesInsteadOfMatchingText(string version, RangeMatch? expected)
    {
        await BaselineAsync();
        var hit = (await _queries.SearchAsync(new("openssh", version), Ct)).Hits.SingleOrDefault(h => h.Id == new CveId(2024, 6387));
        Assert.Equal(expected, hit?.VersionMatch);
    }

    [Theory]
    [InlineData("\" OR 1=1 --")]
    [InlineData("NEAR(a b) AND *")]
    [InlineData("'; DROP TABLE Cve; --")]
    [InlineData("***")]
    public async Task HostileSearchTextIsLiteral(string text)
    {
        await BaselineAsync();
        Assert.Empty((await _queries.SearchAsync(new(text), Ct)).Hits);
        Assert.Equal(3, (await _queries.GetSummaryAsync(Ct)).Cves);
    }

    [Fact]
    public async Task SearchFindsByIdPagesAndFiltersSeverity()
    {
        await BaselineAsync();
        Assert.Equal("CVE-2024-6387", Assert.Single((await _queries.SearchAsync(new("cve-2024-6387"), Ct)).Hits).Id.ToString());
        Assert.Equal("CVE-2021-44228", Assert.Single((await _queries.SearchAsync(new(Severity: Severity.Critical), Ct)).Hits).Id.ToString());
        var first = await _queries.SearchAsync(new(PageSize: 2), Ct);
        var second = await _queries.SearchAsync(new(PageSize: 2, Page: 1), Ct);
        Assert.True(first.HasMore);
        Assert.False(second.HasMore);
        Assert.Equal(3, first.Hits.Concat(second.Hits).Select(h => h.Id).Distinct().Count());
    }
}
