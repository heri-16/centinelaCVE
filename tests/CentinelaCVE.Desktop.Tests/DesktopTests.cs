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
using CentinelaCVE.Infrastructure;
using CentinelaCVE.Infrastructure.Agent;
using CentinelaCVE.Infrastructure.Assistant;
using CentinelaCVE.Infrastructure.Localization;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Secrets;
using CentinelaCVE.Infrastructure.Settings;
using CentinelaCVE.Infrastructure.Inventory;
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
    private readonly FakeSecrets _secrets = new();
    private readonly FakeChannel _desktop = new(AlertChannel.Desktop), _telegram = new(AlertChannel.Telegram), _mail = new(AlertChannel.Mail);
    private int _systemctl;

    public DesktopTests() => CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("es-ES");

    public void Dispose() => _env.Dispose();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private async Task<(MainViewModel Main, MainWindow Window)> StartAsync(bool withData)
    {
        var services = new AppServices(_env.Paths, new HttpClient(_env.Server), new LocalScanner(Path.Combine(_env.Paths.Root, "root"), _ => Task.FromResult<string?>(null)),
            _secrets, [_desktop, _telegram, _mail], new AgentInstaller(Path.Combine(_env.Paths.Root, "units"), "agente", (_, _) => Task.FromResult(_systemctl)));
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

    [AvaloniaFact]
    public async Task ScansThisComputerAndExplainsTheResult()
    {
        var (main, window) = await StartAsync(true);
        Assert.True(main.Dashboard.HasNoInventory);
        main.Selected = main.Items[3];
        await main.Inventory.LoadAsync();
        window.UpdateLayout();
        Assert.Contains(L.Get("Inventory_Empty"), Texts(window));

        await main.Inventory.ScanCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("Inventory_ScanFailed"), main.Inventory.Status);

        var root = Path.Combine(_env.Paths.Root, "root");
        Directory.CreateDirectory(Path.Combine(root, "etc"));
        Directory.CreateDirectory(Path.Combine(root, "var/lib/dpkg"));
        await File.WriteAllTextAsync(Path.Combine(root, "etc/os-release"), "ID=ubuntu\nVERSION_ID=22.04\nPRETTY_NAME=\"Ubuntu 22.04 LTS\"", Ct);
        await File.WriteAllTextAsync(Path.Combine(root, "var/lib/dpkg/status"), "Package: openssh-server\nStatus: install ok installed\nSource: openssh\nVersion: 1:8.9p1-3ubuntu0.7\n\nPackage: zzz\nStatus: install ok installed\nVersion: 1-1\n", Ct);
        await main.Inventory.ScanCommand.ExecuteAsync(null);
        window.UpdateLayout();
        // Without the advisories of Ubuntu, nothing is claimed.
        Assert.Equal(L.Format("AssetState_Review", 2), Assert.Single(main.Inventory.Rows).State);

        main.Inventory.Rows[0].OpenCommand.Execute(null);
        var asset = Assert.IsType<AssetViewModel>(main.Page);
        await asset.LoadAsync();
        Assert.Contains("Ubuntu 22.04", asset.MissingText);
        Assert.False(asset.CanEditPackages);
        _env.Server.Serve("https://security-metadata.canonical.com/oval/com.ubuntu.jammy.cve.oval.xml.bz2", TestEnvironment.Fixture("ubuntu-jammy.oval.xml.bz2"));
        await asset.DownloadCommand.ExecuteAsync(null);
        window.UpdateLayout();
        Assert.Null(asset.MissingText);
        Assert.Equal("CVE-2024-6387", Assert.Single(asset.Findings).Name);
        Assert.Contains(L.Get("AssetState_Vulnerable1"), Texts(window));
        asset.OnlyFixable = true;
        Assert.Single(asset.Findings);
        asset.StateFilter = asset.States.Single(o => o.Value == ComponentState.NoAdvisories);
        Assert.Equal("zzz", Assert.Single(asset.Components).Name);

        await main.Dashboard.LoadAsync();
        Assert.True(main.Dashboard.HasInventory);
        Assert.Equal("1", main.Dashboard.Affected);
        Assert.Equal("CVE-2024-6387", Assert.Single(main.Dashboard.First).Name);

        await main.OpenCveAsync(new CveId(2024, 6387));
        ((DetailViewModel)main.Page!).BackCommand.Execute(null);
        Assert.Same(asset, main.Page);

        asset.StateFilter = null;
        asset.Components.Single(c => c.Name == "openssh-server").ExplainCommand.Execute(null);
        Assert.Same(main.Check, main.Page);
        for (var i = 0; i < 200 && !main.Check.HasResult; i++) await Task.Delay(10, Ct);
        Assert.Equal(L.Get("Verdict_Vulnerable"), main.Check.Verdict);
        window.Close();
    }

    [AvaloniaFact]
    public async Task ImportsAddsEditsAndDeletes()
    {
        var (main, window) = await StartAsync(true);
        var inventory = main.Inventory;
        main.Selected = main.Items[3];
        await inventory.ImportAsync("equipos.csv", () => Task.FromResult<Stream>(new MemoryStream("empresa,equipo,sistema,paquete,version\nTaller,srv,Debian 12,curl,1-1\nTaller,srv,Debian 12,,\nOtra,web,PyPI,django,3.2\n"u8.ToArray())));
        Assert.Equal(L.Format("Inventory_ImportedSkipped", 2, 2, 1), inventory.Status);
        await inventory.ImportAsync("foto.csv", () => Task.FromResult<Stream>(new MemoryStream([0xFF, 0xD8, 0x00, 0x01])));
        Assert.Equal(L.Get("Inventory_BadFile"), inventory.Status);
        Assert.Equal(2, inventory.Rows.Count);
        inventory.CompanyIndex = inventory.Companies.ToList().IndexOf("Otra");
        Assert.Equal("web", Assert.Single(inventory.Rows).Name);
        inventory.CompanyIndex = 0;

        inventory.AddCommand.Execute(null);
        await inventory.SaveCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("Inventory_NeedsName"), inventory.Status);
        (inventory.NewName, inventory.NewCompany) = ("srv", "Taller");
        await inventory.SaveCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("Inventory_Exists"), inventory.Status);
        inventory.NewName = "nuevo";
        inventory.NewSystem = inventory.Systems.Single(o => o.Value.Id == "debian:12");
        await inventory.SaveCommand.ExecuteAsync(null);
        var asset = Assert.IsType<AssetViewModel>(main.Page);
        await asset.LoadAsync();
        window.UpdateLayout();
        Assert.Equal("nuevo", asset.Name);

        asset.NewPackage = "openssl";
        asset.NewVersion = "3.0.11-1";
        await asset.AddPackageCommand.ExecuteAsync(null);
        await Assert.Single(asset.Components).RemoveCommand.ExecuteAsync(null);
        Assert.Empty(asset.Components);

        asset.EditCommand.Execute(null);
        asset.EditName = "final";
        asset.EditCompany = "";
        await asset.SaveCommand.ExecuteAsync(null);
        Assert.Equal("final", asset.Name);
        asset.AskDeleteCommand.Execute(null);
        Assert.NotNull(asset.DeleteText);
        await asset.DeleteCommand.ExecuteAsync(null);
        Assert.Same(inventory, main.Page);
        await inventory.LoadAsync();
        Assert.Equal(["srv", "web"], inventory.Rows.Select(r => r.Name).Order());
        Assert.Empty(_env.Server.Requests);
        window.Close();
    }

    [AvaloniaFact]
    public async Task ShowsAlertsAndMarksThemRead()
    {
        var (main, window) = await StartAsync(true);
        main.Selected = main.Items[4];
        await main.Alerts.LoadAsync();
        window.UpdateLayout();
        Assert.Contains(L.Get("Alerts_Empty"), Texts(window));

        await using (var db = _env.Database.OpenUser())
        {
            db.Alerts.Add(new Alert { Name = "CVE-2024-6387", CveKey = new CveId(2024, 6387).Key, AssetName = "srv", Package = "openssh", Severity = Severity.High, IsKev = true, CreatedAt = DateTime.UtcNow,
                Deliveries = { new AlertDelivery { Channel = AlertChannel.Desktop, DeliveredAt = DateTime.UtcNow }, new AlertDelivery { Channel = AlertChannel.Mail, Attempts = 1, LastError = DeliveryErrorKind.Credentials, NextAttemptAt = DateTime.UtcNow.AddHours(1) } } });
            db.Alerts.Add(new Alert { Kind = AlertKind.Source, Name = "osv:Red Hat", DataDate = new DateTime(2026, 12, 29), CreatedAt = DateTime.UtcNow.AddDays(-1) });
            await db.SaveChangesAsync(Ct);
        }

        await main.TickAsync();
        window.UpdateLayout();
        Assert.Equal("Alertas y noticias (2)", main.Items[4].Title);
        var texts = Texts(window);
        Assert.Contains("CVE-2024-6387 afecta a srv", texts);
        Assert.Contains("Red Hat no se actualiza. Se usan los datos del 29/12/2026.", texts);
        Assert.Contains(texts, t => t.EndsWith("escritorio, correo (falló: clave no aceptada)"));

        await main.Alerts.Rows[0].OpenCommand.ExecuteAsync(null);
        Assert.IsType<DetailViewModel>(main.Page);
        Assert.Equal("Alertas y noticias (1)", main.Items[4].Title);
        main.ReturnToSection();
        main.Alerts.FilterIndex = 1;
        await main.Alerts.MarkAllCommand.ExecuteAsync(null);
        Assert.Empty(main.Alerts.Rows);
        Assert.Equal("Alertas y noticias", main.Items[4].Title);
        window.Close();
    }

    [AvaloniaFact]
    public async Task SavesSettingsAndKeepsKeysOnlyInTheKeyring()
    {
        const string token = "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef";
        var (main, window) = await StartAsync(true);
        main.Selected = main.Items[6];
        var s = main.Settings;
        await s.LoadAsync();
        window.UpdateLayout();
        Assert.Contains("Cada 6 horas", Texts(window));
        Assert.False(s.TelegramEnabled || s.MailEnabled || s.Background || s.TelegramDetails || s.MailDetails);

        s.TelegramEnabled = true;
        await s.SaveCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("Settings_NeedsToken"), s.Status);
        s.Token.Text = token;
        await s.SaveCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("Settings_BadChat"), s.Status);
        _env.Server.Serve($"https://api.telegram.org/bot{token}/getUpdates", """{"ok":true,"result":[{"message":{"chat":{"id":42}}}]}""");
        await s.FindChatCommand.ExecuteAsync(null);
        Assert.Equal("42", s.Chat);
        _secrets.Locked = true;
        await s.SaveCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("Settings_Keyring"), s.Status);
        _secrets.Locked = false;
        s.Background = true;
        await s.SaveCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("Settings_Saved"), s.Status);
        Assert.True(File.Exists(Path.Combine(_env.Paths.Root, "units", "centinelacve-agent.timer")));
        Assert.Equal(token, _secrets.Values[SecretNames.TelegramToken]);
        await using (var db = _env.Database.OpenUser())
            Assert.DoesNotContain(db.Settings.ToList(), x => x.Value.Contains(token));

        await s.TestTelegramCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("Settings_TestOk"), s.Status);
        Assert.Single(_telegram.Sent);
        await s.TestMailCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("Settings_BadMail"), s.Status);
        (s.Host, s.User, s.To, s.Password.Text) = ("smtp.example.org", "a@example.org", "b@example.org", "x");
        _mail.Failure = new(DeliveryErrorKind.Credentials);
        await s.TestMailCommand.ExecuteAsync(null);
        Assert.Equal("La prueba no se envió: clave no aceptada.", s.Status);

        s.Background = false;
        await s.SaveCommand.ExecuteAsync(null);
        _systemctl = 1;
        s.Background = true;
        await s.SaveCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("Settings_NoSystemd"), s.Status);
        Assert.False(s.Background);

        await s.Token.RemoveCommand.ExecuteAsync(null);
        Assert.False(_secrets.Values.ContainsKey(SecretNames.TelegramToken));
        await s.LoadAsync();
        Assert.Equal(("42", true, false), (s.Chat, s.Password.IsSaved, s.Token.IsSaved));
        window.Close();
    }

    [AvaloniaFact]
    public async Task NvdIsAskedOnlyOnRequest()
    {
        var (main, window) = await StartAsync(true);
        await main.OpenCveAsync(new CveId(2024, 6387));
        var detail = Assert.IsType<DetailViewModel>(main.Page);
        Assert.Empty(_env.Server.Requests);
        await detail.FetchNvdCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("Nvd_Network"), detail.NvdStatus);
        _env.Server.Serve("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-6387", TestEnvironment.Fixture("nvd-CVE-2024-6387.json"));
        await detail.FetchNvdCommand.ExecuteAsync(null);
        window.UpdateLayout();
        Assert.Null(detail.NvdStatus);
        Assert.Contains("Analyzed", detail.Nvd.Select(r => r.Value));
        window.Close();
    }

    [AvaloniaFact]
    public async Task ShowsHeadlinesOfTheChosenFeeds()
    {
        const string incibe = "https://www.incibe.es/incibe-cert/alerta-temprana/avisos/feed";
        _env.Server.Serve(incibe, TestEnvironment.Fixture("feed-incibe.xml"));
        var (main, window) = await StartAsync(false);
        var news = main.Alerts.News;
        await news.OpenAsync();
        main.Selected = main.Items[4];
        window.UpdateLayout();
        Assert.Equal(3, news.Rows.Count);
        Assert.Contains("Múltiples vulnerabilidades en productos de PaperCut", Texts(window));
        Assert.Contains(news.Feeds, f => f is { Title: "CISA", Error: not null });

        news.NewUrl = "http://example.org/rss";
        await news.AddCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("News_BadUrl"), news.Status);
        _env.Server.Serve("https://example.org/page", "<html><body>hola</body></html>");
        news.NewUrl = "https://example.org/page";
        await news.AddCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("News_NotFeed"), news.Status);
        _env.Server.Serve("https://example.org/feed", TestEnvironment.Fixture("feed-projectzero.xml"));
        news.NewUrl = "https://example.org/feed";
        await news.AddCommand.ExecuteAsync(null);
        Assert.Null(news.Status);
        Assert.Equal(6, news.Rows.Count);
        await news.Feeds.Single(f => f.IsCustom).RemoveCommand.ExecuteAsync(null);
        Assert.Equal(3, news.Rows.Count);
        window.Close();
    }

    private void ServeOllama(params string[] replies)
    {
        var queue = new Queue<string>(replies);
        _env.Server.Routes["http://127.0.0.1:11434/api/chat"] = r =>
        {
            _asked.Add(r.Content!.ReadAsStringAsync().Result);
            return queue.TryDequeue(out var reply)
                ? new(System.Net.HttpStatusCode.OK) { Content = new StringContent(System.Text.Json.JsonSerializer.Serialize(new { message = new { content = reply } })) }
                : new(System.Net.HttpStatusCode.InternalServerError);
        };
    }

    private readonly List<string> _asked = [];

    [AvaloniaFact]
    public async Task TheAssistantIsOffAndItsSettingsAreChecked()
    {
        var (main, window) = await StartAsync(true);
        main.Selected = main.Items[5];
        await main.Assistant.LoadAsync();
        window.UpdateLayout();
        Assert.Contains(L.Get("Assistant_Off"), Texts(window));
        main.Assistant.OpenSettingsCommand.Execute(null);
        var s = main.Settings;
        Assert.Same(s, main.Page);
        await s.LoadAsync();

        s.Provider = s.Providers[1];
        await s.SaveCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("Settings_NeedsClaudeKey"), s.Status);
        s.ClaudeKey.Text = "sk-ant-prueba";
        await s.SaveCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("Settings_Saved"), s.Status);
        Assert.Equal("sk-ant-prueba", _secrets.Values[SecretNames.ClaudeKey]);

        s.Provider = s.Providers[2];
        s.OllamaUrl = "http://192.168.1.9:11434";
        await s.FindModelsCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("Settings_BadOllama"), s.Status);
        s.OllamaUrl = AssistantOptions.DefaultOllama;
        await s.SaveCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("Settings_NeedsModel"), s.Status);
        await s.FindModelsCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("Settings_OllamaOff"), s.Status);
        _env.Server.Serve("http://127.0.0.1:11434/api/tags", """{"models":[{"name":"b"},{"name":"a"}]}""");
        await s.FindModelsCommand.ExecuteAsync(null);
        Assert.Equal("a", s.OllamaModel);
        await s.SaveCommand.ExecuteAsync(null);
        await s.LoadAsync();
        Assert.True(s.UsesOllama);
        Assert.Equal("a", s.OllamaModel);
        window.Close();
    }

    [AvaloniaFact]
    public async Task TheEngineDecidesAndTheAssistantExplains()
    {
        var (main, window) = await StartAsync(true);
        await new AssistantOptions(AssistantProvider.Ollama, "claude-opus-5-6", AssistantOptions.DefaultOllama, "m").SaveAsync(new SettingsStore(_env.Database), Ct);
        _env.Server.Serve("https://security-metadata.canonical.com/oval/com.ubuntu.jammy.cve.oval.xml.bz2", TestEnvironment.Fixture("ubuntu-jammy.oval.xml.bz2"));
        main.Check.Prefill(Platform.Find("ubuntu:22.04"), "openssh-server", "1:8.9p1-3ubuntu0.10", null);
        await main.Check.CheckCommand.ExecuteAsync(null);
        await main.Check.DownloadCommand.ExecuteAsync(null);

        main.Selected = main.Items[5];
        var chat = main.Assistant;
        await chat.LoadAsync();
        ServeOllama(
            """{"platform":"","package":"openssh-server","version":"","cve":"CVE-2024-6387"}""",
            """{"verdict":"None","explanation":"Es un fallo de OpenSSH."}""",
            """{"platform":"ubuntu:22.04","package":"openssh-server","version":"1:8.9p1-3ubuntu0.10","cve":"CVE-2024-6387"}""",
            """{"verdict":"NotAffected","explanation":"Ubuntu ya lo corrigió."}""",
            """{"platform":"ubuntu:22.04","package":"openssh-server","version":"1:8.9p1-3ubuntu0.7","cve":""}""",
            """{"verdict":"NotAffected","explanation":"Puedes estar tranquilo."}""",
            """{"platform":"","package":"","version":"","cve":""}""");

        chat.Text = "¿Me afecta regreSSHion en openssh-server?";
        await chat.SendCommand.ExecuteAsync(null);
        Assert.Contains("el CVE", chat.Entries.OfType<UnderstoodEntry>().Single().Guessed);
        Assert.Null(chat.Entries.OfType<AnswerEntry>().Single().Verdict);
        Assert.Contains("el sistema y su versión", chat.Entries.OfType<NoteEntry>().Single().Text);

        // The second message completes the first.
        chat.Text = "Ubuntu 22.04, 1:8.9p1-3ubuntu0.10";
        await chat.SendCommand.ExecuteAsync(null);
        window.UpdateLayout();
        Assert.Contains("regreSSHion", _asked[2]);
        var answer = chat.Entries.OfType<AnswerEntry>().Last();
        Assert.Equal(("NO AFECTADO", "Ubuntu ya lo corrigió."), (answer.Verdict, answer.Explanation));
        Assert.Contains("NO AFECTADO", Texts(window));
        Assert.Contains(L.Get("Assistant_Written"), Texts(window));

        // A model that says the opposite is not shown, and the verdict stays.
        chat.Text = "¿Y con ubuntu 22.04 openssh-server 1:8.9p1-3ubuntu0.7?";
        await chat.SendCommand.ExecuteAsync(null);
        window.UpdateLayout();
        answer = chat.Entries.OfType<AnswerEntry>().Last();
        Assert.Equal(("VULNERABLE", (string?)null, L.Get("Assistant_Discarded")), (answer.Verdict, answer.Explanation, answer.ExplanationNote));
        Assert.DoesNotContain("Puedes estar tranquilo.", Texts(window));

        chat.Text = "Cuéntame un chiste";
        await chat.SendCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("Assistant_OutOfScope"), chat.Entries.OfType<NoteEntry>().Last().Text);
        chat.Text = "otra";
        await chat.SendCommand.ExecuteAsync(null);
        Assert.Equal(L.Get("Assistant_ErrorInvalidReply"), chat.Entries.OfType<NoteEntry>().Last().Text);
        Assert.False(chat.IsBusy);

        chat.Entries.OfType<UnderstoodEntry>().Last().FixCommand.Execute(null);
        Assert.Same(main.Check, main.Page);
        Assert.Equal(("openssh-server", "1:8.9p1-3ubuntu0.7", false), (main.Check.Package, main.Check.Version, main.Check.HasResult));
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

    [AvaloniaFact]
    public async Task TheWholeWindowCanBeInEnglish()
    {
        var (main, window) = await StartAsync(true);
        var s = main.Settings;
        await s.LoadAsync();
        Assert.Equal("Español", s.Language!.Name);
        s.Language = s.AvailableLanguages.Single(l => l.Value == "en");
        await s.SaveCommand.ExecuteAsync(null);
        Assert.Equal("Cambios guardados. Cierra y vuelve a abrir la aplicación para cambiar el idioma.", s.Status);
        window.Close();

        var before = (CultureInfo.DefaultThreadCurrentCulture, CultureInfo.DefaultThreadCurrentUICulture);
        try
        {
            Languages.Apply(_env.Paths);
            (main, window) = await StartAsync(true);
            await main.Settings.LoadAsync();
            Assert.Equal("English", main.Settings.Language!.Name);
            foreach (var item in main.Items)
            {
                main.Selected = item;
                await Task.Delay(50, Ct);
                window.UpdateLayout();
                Assert.DoesNotContain(Texts(window), t => t != "Español" && t != "Language / Idioma" && Regex.IsMatch(t, "[áéíóúñ¿¡«»]"));
            }

            Assert.Equal("Dashboard", main.Items[0].Title);
            Assert.Equal("99.5%", Display.Epss(0.99543));
            Assert.Equal("2024-07-01", Display.Date(new DateTime(2024, 7, 1)));
            window.Close();
        }
        finally { (CultureInfo.DefaultThreadCurrentCulture, CultureInfo.DefaultThreadCurrentUICulture) = before; }
    }

    [Theory]
    [InlineData("CentinelaCVE.Desktop", "Strings")]
    [InlineData("CentinelaCVE.Infrastructure", "Messages")]
    public void TheTranslationIsComplete(string project, string file)
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(root.FullName, "CentinelaCVE.slnx"))) root = root.Parent!;
        Dictionary<string, string> Read(string name) => XDocument.Load(Path.Combine(root.FullName, "src", project, "Localization", name)).Descendants("data")
            .ToDictionary(d => d.Attribute("name")!.Value, d => d.Element("value")!.Value);
        var (spanish, english) = (Read(file + ".resx"), Read(file + ".en.resx"));
        Assert.Equal(spanish.Keys.Order(), english.Keys.Order());
        // The same data must appear in both; only its position may change.
        static string Holes(string text) => string.Join(' ', Regex.Matches(text, @"\{\d\}").Select(m => m.Value).Distinct().Order());
        Assert.Equal([], spanish.Where(t => Holes(t.Value) != Holes(english[t.Key])).Select(t => t.Key));
        Assert.Equal([], english.Where(t => t.Value.Length == 0 || t.Key != "Settings_Language" && Regex.IsMatch(t.Value, "[áéíóúñ¿¡«»]")).Select(t => t.Key));
    }

    [Fact]
    public void EveryTextUsedExists()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(root.FullName, "CentinelaCVE.slnx"))) root = root.Parent!;
        var desktop = Path.Combine(root.FullName, "src", "CentinelaCVE.Desktop");
        var known = XDocument.Load(Path.Combine(desktop, "Localization", "Strings.resx")).Descendants("data").Select(d => d.Attribute("name")!.Value).ToHashSet();
        var used = Directory.EnumerateFiles(desktop, "*.*", SearchOption.AllDirectories)
            .Where(f => (f.EndsWith(".cs") || f.EndsWith(".axaml")) && !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}"))
            .SelectMany(f => Regex.Matches(File.ReadAllText(f), """\{l:T (\w+)\}|"((?:Settings|Nvd|Alerts|Nav|News|Assistant)_\w+)"|L\.(?:Get|Format)\("(\w+[^_"])"(?! \+)"""))
            .Select(m => m.Groups.Values.Skip(1).First(g => g.Success).Value)
            .Where(k => k != "Assistant_Error")
            .Concat(Enum.GetNames<Severity>().Select(s => "Severity_" + s))
            .Concat(Enum.GetNames<AffectedStatus>().Select(s => "Status_" + s))
            .Concat(Enum.GetValues<SyncErrorKind>().Where(e => e != SyncErrorKind.None).Select(e => "Error_" + e))
            .Concat(SourceIds.Core.Append("debian").Select(s => "Source_" + s))
            .Concat(Enum.GetNames<Verdict>().Select(v => "Verdict_" + v))
            .Concat(Enum.GetNames<StatementKind>().Select(s => "Statement_" + s))
            .Concat(Enum.GetNames<ComponentState>().Select(c => "ComponentState_" + c))
            .Concat(Enum.GetNames<AssetOrigin>().Select(o => "Origin_" + o))
            .Concat(Enum.GetNames<AssistantErrorKind>().Select(k => "Assistant_Error" + k))
            .Concat(Enum.GetNames<AlertChannel>().Select(c => "Channel_" + c))
            .Concat(Enum.GetValues<DeliveryErrorKind>().Where(e => e != DeliveryErrorKind.None).Select(e => "Delivery_" + e))
            .Concat(Enum.GetNames<Reason>().Select(r => "Reason_" + r));
        Assert.Equal([], used.Distinct().Except(known));
    }
}
