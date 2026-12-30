using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.VisualTree;
using CentinelaCVE.Core;
using CentinelaCVE.Core.Verdicts;
using CentinelaCVE.Desktop.Controls;
using CentinelaCVE.Desktop.Localization;
using CentinelaCVE.Desktop.ViewModels;
using CentinelaCVE.Desktop.Views;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Sources;
using CentinelaCVE.Infrastructure.Tests;

[assembly: AvaloniaTestApplication(typeof(CentinelaCVE.Desktop.Tests.TestAppBuilder))]

namespace CentinelaCVE.Desktop.Tests;

public static class TestAppBuilder
{
    public static AppBuilder BuildAvaloniaApp() => AppBuilder.Configure<App>().UseHeadless(new AvaloniaHeadlessPlatformOptions());
}

public sealed class DesktopTests : IDisposable
{
    private readonly TestEnvironment _env = new();

    public DesktopTests() => CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("es-ES");

    public void Dispose() => _env.Dispose();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private async Task<(MainViewModel Main, MainWindow Window)> StartAsync(bool withData)
    {
        var services = new AppServices(_env.Paths, new HttpClient(_env.Server));
        await services.Database.InitializeAsync(Ct);
        if (withData)
        {
            await using var connection = await services.Database.OpenCatalogConnectionAsync(Ct);
            await using var writer = new CatalogWriter(connection);
            writer.Upsert(new[] { "CVE-2024-6387.json", "CVE-2021-44228.json" }.Select(f => CveListParser.Parse(TestEnvironment.Fixture(f))!));
        }

        var main = new MainViewModel(services);
        var window = new MainWindow { DataContext = main };
        window.Show();
        await main.StartAsync();
        window.UpdateLayout();
        return (main, window);
    }

    private static List<string> Texts(Visual root) =>
        [.. root.GetVisualDescendants().OfType<TextBlock>().Where(t => t.IsEffectivelyVisible).Select(t => t.Text ?? "")];

    [AvaloniaFact]
    public async Task FirstStartInvitesToDownloadData()
    {
        var (main, window) = await StartAsync(false);
        Assert.True(main.Dashboard.IsEmpty);
        Assert.Contains(L.Get("Dashboard_Welcome"), Texts(window));
        window.Close();
    }

    [AvaloniaFact]
    public async Task SearchThenOpenThenReturn()
    {
        var (main, window) = await StartAsync(true);
        main.Selected = main.Items[1];
        main.Search.Text = "openssh";
        main.Search.Version = "9.6p1";
        await main.Search.SearchCommand.ExecuteAsync(null);
        window.UpdateLayout();
        var row = Assert.Single(main.Search.Rows);
        Assert.Equal(BadgeKind.High, row.SeverityKind);
        Assert.Contains("Alta", Texts(window));
        Assert.Contains(L.Get("Match_Affected"), Texts(window));

        await main.OpenCveAsync(new CveId(2024, 6387));
        window.UpdateLayout();
        var detail = Assert.IsType<DetailViewModel>(main.Page);
        Assert.Contains(detail.Ranges, r => r.Versions == "Desde 8.5p1 hasta 9.7p1 incluida");
        // The KEV catalog was never downloaded, so the screen must not claim the CVE is not listed.
        Assert.Equal(L.Get("Common_NoData"), detail.Metrics.Single(m => m.Name == "KEV").Value);
        Assert.NotEmpty(window.GetVisualDescendants().OfType<DetailView>());

        detail.BackCommand.Execute(null);
        Assert.Same(main.Search, main.Page);
        Assert.Single(main.Search.Rows);
        window.Close();
    }

    [AvaloniaFact]
    public async Task EmptyResultWarnsThatItIsNotSafe()
    {
        var (main, window) = await StartAsync(true);
        main.Selected = main.Items[1];
        main.Search.Text = "noexiste";
        await main.Search.SearchCommand.ExecuteAsync(null);
        window.UpdateLayout();
        Assert.Contains(L.Get("Search_EmptyText"), Texts(window));
        window.Close();
    }

    [AvaloniaFact]
    public async Task FailedSyncIsShownAndTheAppKeepsWorking()
    {
        var (main, window) = await StartAsync(true);
        await main.Dashboard.SyncCommand.ExecuteAsync(null);
        Assert.False(main.Dashboard.IsSyncing);
        Assert.Equal(L.Get("Sync_DoneWithErrors"), main.Dashboard.Status);
        Assert.All(main.Dashboard.Sources, s => Assert.Equal(L.Get("Error_Network"), s.State));
        window.Close();
    }

    [AvaloniaFact]
    public async Task UnknownCveShowsAMessage()
    {
        var (main, window) = await StartAsync(true);
        await main.OpenCveAsync(new CveId(2020, 1234));
        Assert.Equal(L.Get("Detail_Missing"), ((DetailViewModel)main.Page!).Message);
        window.Close();
    }

    [AvaloniaFact]
    public async Task DownloadsThePlatformThenGivesTheVerdict()
    {
        var (main, window) = await StartAsync(true);
        main.Selected = main.Items[2];
        var check = main.Check;
        await check.CheckCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("Check_NeedsPlatform"), check.InputError);

        check.Platform = check.Platforms.Single(p => p.Value.Id == "ubuntu:22.04");
        check.Package = "openssh-server";
        check.Version = "1:8.9p1-3ubuntu0.10";
        check.Cve = "6387";
        await check.CheckCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("Check_BadCve"), check.InputError);

        check.Cve = "cve-2024-6387";
        await check.CheckCommand.ExecuteAsync(null);
        Assert.True(check.NeedsDownload);
        Assert.Equal(BadgeKind.Medium, check.VerdictKind);

        await check.DownloadCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("Check_DownloadFailed"), check.Status);
        Assert.Equal(L.Get("Verdict_InsufficientData"), check.Verdict);

        _env.Server.Serve("https://security-metadata.canonical.com/oval/com.ubuntu.jammy.cve.oval.xml.bz2", TestEnvironment.Fixture("ubuntu-jammy.oval.xml.bz2"));
        await check.DownloadCommand.ExecuteAsync(null);
        window.UpdateLayout();
        Assert.Contains("NO AFECTADO", Texts(window));
        Assert.Contains("8.9p1", check.Backport);
        Assert.Contains(check.Facts, f => f.Value == "openssh");

        check.Version = "1:8.9p1-3ubuntu0.7";
        check.Cve = null;
        await check.CheckCommand.ExecuteAsync(null);
        window.UpdateLayout();
        Assert.Contains("VULNERABLE", Texts(window));
        Assert.Equal("CVE-2024-6387", Assert.Single(check.Rows).Name);

        check.Platform = check.Platforms.Single(p => p.Value.Id == "kali");
        check.Version = "1:9.6p1-1";
        _env.Server.Serve("https://security-tracker.debian.org/tracker/data/json", TestEnvironment.Fixture("debian-tracker.json"));
        await check.CheckCommand.ExecuteAsync(null);
        await check.DownloadCommand.ExecuteAsync(null); // The package index is not served: the tracker alone must not be enough.
        Assert.Equal(L.Get("Verdict_InsufficientData"), check.Verdict);

        await main.OpenCveAsync(new CveId(2024, 6387));
        var detail = Assert.IsType<DetailViewModel>(main.Page);
        Assert.Equal("Ubuntu 22.04 · openssh", detail.Distros.Last().Product);
        detail.BackCommand.Execute(null);
        Assert.Same(check, main.Page);
        await main.Dashboard.LoadAsync();
        Assert.Contains(main.Dashboard.Sources, s => s.Name == "Avisos de Ubuntu 22.04");
        window.Close();
    }

    [Fact]
    public void PublisherDatesDoNotShiftWithTheTimeZone() =>
        Assert.Equal("21/12/2026", Display.Date(new DateTime(2026, 12, 21, 0, 0, 0, DateTimeKind.Utc)));

    [Theory]
    [InlineData(0.99999, "99,9 %")]
    [InlineData(0.99543, "99,5 %")]
    [InlineData(1.0, "100,0 %")]
    [InlineData(null, "Sin datos")]
    public void EpssNeverRoundsUpToCertainty(double? score, string expected) => Assert.Equal(expected, Display.Epss(score));

    [Theory]
    [InlineData("0", "2.0", null, "Anteriores a 2.0")]
    [InlineData("1.0", "*", null, "Desde 1.0")]
    [InlineData("0", "*", null, "Todas las versiones")]
    [InlineData("5.6.0", null, "5.6.0", "5.6.0")]
    [InlineData(null, null, null, "Sin versiones comparables")]
    public void DescribesRanges(string? from, string? before, string? last, string expected) =>
        Assert.Equal(expected, Display.Range(from, before, last, AffectedStatus.Unknown));

    [Fact]
    public void EveryTextUsedExists()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(root.FullName, "CentinelaCVE.slnx"))) root = root.Parent!;
        var desktop = Path.Combine(root.FullName, "src", "CentinelaCVE.Desktop");
        var known = XDocument.Load(Path.Combine(desktop, "Localization", "Strings.resx")).Descendants("data").Select(d => d.Attribute("name")!.Value).ToHashSet();
        var used = Directory.EnumerateFiles(desktop, "*.*", SearchOption.AllDirectories)
            .Where(f => (f.EndsWith(".cs") || f.EndsWith(".axaml")) && !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}"))
            .SelectMany(f => Regex.Matches(File.ReadAllText(f), """\{l:T (\w+)\}|L\.(?:Get|Format)\("(\w+[^_"])"(?! \+)"""))
            .Select(m => m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value)
            .Concat(Enum.GetNames<Severity>().Select(s => "Severity_" + s))
            .Concat(Enum.GetNames<AffectedStatus>().Select(s => "Status_" + s))
            .Concat(Enum.GetValues<SyncErrorKind>().Where(e => e != SyncErrorKind.None).Select(e => "Error_" + e))
            .Concat(SourceIds.Core.Append("debian").Select(s => "Source_" + s))
            .Concat(Enum.GetNames<Verdict>().Select(v => "Verdict_" + v))
            .Concat(Enum.GetNames<StatementKind>().Select(s => "Statement_" + s))
            .Concat(Enum.GetNames<Reason>().Select(r => "Reason_" + r));
        Assert.Equal([], used.Distinct().Except(known));
    }
}
