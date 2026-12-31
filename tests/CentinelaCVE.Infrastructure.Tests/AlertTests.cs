using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using CentinelaCVE.Core;
using CentinelaCVE.Core.Verdicts;
using CentinelaCVE.Infrastructure.Agent;
using CentinelaCVE.Infrastructure.Alerts;
using CentinelaCVE.Infrastructure.Checks;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Inventory;
using CentinelaCVE.Infrastructure.Secrets;
using CentinelaCVE.Infrastructure.Settings;
using CentinelaCVE.Infrastructure.Sources;
using CentinelaCVE.Infrastructure.Sync;
using Microsoft.EntityFrameworkCore;

namespace CentinelaCVE.Infrastructure.Tests;

public sealed class AlertTests : IDisposable
{
    private static readonly DateTime Start = new(2026, 5, 10, 12, 0, 0, DateTimeKind.Utc);
    private static readonly Preferences Defaults = new(6, false, AlertLevel.Critical, true, new(false, "", false), new(false, "", 587, "", "", "", false));

    private readonly TestEnvironment _env = new();
    private readonly FixedClock _clock = new(Start);
    private readonly SettingsStore _settings;
    private readonly FakeSecrets _secrets = new();
    private readonly FakeChannel _desktop = new(AlertChannel.Desktop), _telegram = new(AlertChannel.Telegram), _mail = new(AlertChannel.Mail);

    public AlertTests()
    {
        CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("es-ES");
        _settings = new SettingsStore(_env.Database);
    }

    public void Dispose() => _env.Dispose();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private DeliveryService Delivery() => new(_env.Database, _settings, [_desktop, _telegram, _mail], _clock);

    private static InventoryFinding F(string name, Severity severity, bool kev = false, string? version = "1") =>
        new() { Package = "openssh", Name = name, CveKey = CveId.TryParse(name, out var id) ? id.Key : null, Severity = severity, IsKev = kev, Version = version, FixedVersion = "2" };

    private async Task<long> AssetAsync()
    {
        await _env.Database.InitializeAsync(Ct);
        await using var db = _env.Database.OpenUser();
        var asset = new Asset { Name = "srv-app-01" };
        db.Assets.Add(asset);
        await db.SaveChangesAsync(Ct);
        return asset.Id;
    }

    private async Task<string[]> ApplyAsync(long id, Preferences p, bool announce, bool complete, params InventoryFinding[] findings)
    {
        await using var db = _env.Database.OpenUser();
        var before = await db.Alerts.Select(a => a.Id).ToListAsync(Ct);
        await AlertRules.ApplyAsync(db, await db.Assets.SingleAsync(a => a.Id == id, Ct), findings, complete, p, announce, _clock.Now, Ct);
        await db.SaveChangesAsync(Ct);
        return await db.Alerts.Where(a => !before.Contains(a.Id)).OrderBy(a => a.Name).Select(a => a.Name).ToArrayAsync(Ct);
    }

    [Fact]
    public async Task AnnouncesEachNewFlawOnce()
    {
        var id = await AssetAsync();
        var old = F("CVE-2020-0001", Severity.Critical);
        Assert.Empty(await ApplyAsync(id, Defaults, true, true, old)); // The first review is the starting point.
        Assert.Empty(await ApplyAsync(id, Defaults, true, true, old));
        var fresh = F("CVE-2026-0001", Severity.Critical);
        Assert.Equal(["CVE-2026-0001"], await ApplyAsync(id, Defaults, true, true, old, fresh, F("CVE-2026-0001", Severity.Critical, version: "3"), F("CVE-2026-0002", Severity.High)));
        Assert.Empty(await ApplyAsync(id, Defaults, true, true, old, fresh, F("CVE-2026-0002", Severity.High)));

        // Exploited now: worth a second alert, also for a flaw below the level until today.
        Assert.Equal(["CVE-2026-0001", "CVE-2026-0002"], await ApplyAsync(id, Defaults, true, true, old, F("CVE-2026-0001", Severity.Critical, true), F("CVE-2026-0002", Severity.High, true)));
        // Leaving KEV and entering again says nothing new.
        Assert.Empty(await ApplyAsync(id, Defaults, true, true, old, fresh, F("CVE-2026-0002", Severity.High, true)));
        Assert.Empty(await ApplyAsync(id, Defaults, true, true, old, F("CVE-2026-0001", Severity.Critical, true), F("CVE-2026-0002", Severity.High, true)));
    }

    [Fact]
    public async Task MissingDataNeitherStartsNorForgets()
    {
        var id = await AssetAsync();
        var flaw = F("CVE-2026-0001", Severity.Critical);
        Assert.Empty(await ApplyAsync(id, Defaults, true, false));
        Assert.Empty(await ApplyAsync(id, Defaults, true, true, flaw)); // Data arrives: still the first complete review.
        Assert.Empty(await ApplyAsync(id, Defaults, true, false)); // Data lost: the flaw is not solved.
        Assert.Empty(await ApplyAsync(id, Defaults, true, true, flaw));
        Assert.Empty(await ApplyAsync(id, Defaults, true, true)); // Really solved, and it returns.
        Assert.Equal(["CVE-2026-0001"], await ApplyAsync(id, Defaults, true, true, flaw));
    }

    [Fact]
    public async Task RespectsTheLevelAndTheUserLooking()
    {
        var id = await AssetAsync();
        await ApplyAsync(id, Defaults, true, true);
        Assert.Empty(await ApplyAsync(id, Defaults, false, true, F("CVE-2026-0001", Severity.Critical)));
        Assert.Empty(await ApplyAsync(id, Defaults with { Level = AlertLevel.Kev }, true, true, F("CVE-2026-0001", Severity.Critical), F("CVE-2026-0002", Severity.Critical)));
        Assert.Equal(["CVE-2026-0003"], await ApplyAsync(id, Defaults with { Level = AlertLevel.High }, true, true, F("CVE-2026-0003", Severity.High), F("CVE-2026-0004", Severity.Medium)));
    }

    [Fact]
    public async Task WarnsOncePerOutageOfAUsedSource()
    {
        await AssetAsync();
        SourceState Failing(string source, double days) => new() { Source = source, LastError = SyncErrorKind.Network, LastSuccessAt = Start.AddDays(-days), DataDate = Start.AddDays(-days) };
        async Task<int> CheckAsync(params SourceState[] states)
        {
            await using var db = _env.Database.OpenUser();
            await AlertRules.CheckSourcesAsync(db, states, ["kev", "osv:Red Hat"], Defaults, _clock.Now, Ct);
            return await db.SaveChangesAsync(Ct) > 0 ? await db.Alerts.CountAsync(Ct) : 0;
        }

        Assert.Equal(0, await CheckAsync(Failing("kev", 1), Failing("osv:npm", 9), new SourceState { Source = "kev", LastError = SyncErrorKind.Network }));
        Assert.Equal(1, await CheckAsync(Failing("osv:Red Hat", 3)));
        Assert.Equal(0, await CheckAsync(Failing("osv:Red Hat", 3)));
        await Delivery().SendPendingAsync(Ct);
        Assert.Equal("Red Hat no se actualiza. Se usan los datos del 07/05/2026.", Assert.Single(_desktop.Sent).Body);
    }

    [Fact]
    public async Task OutsideMessagesHideTheInventoryUnlessAllowed()
    {
        var id = await AssetAsync();
        await ApplyAsync(id, Defaults, true, true);
        var p = Defaults with { Telegram = new(true, "1", false), Mail = new(true, "smtp.example.org", 587, "", "a@example.org", "b@example.org", true) };
        await p.SaveAsync(_settings, Ct);
        await ApplyAsync(id, p, true, true, F("CVE-2026-0001", Severity.Critical), F("CVE-2026-0002", Severity.High, true));
        await Delivery().SendPendingAsync(Ct);

        var outside = Assert.Single(_telegram.Sent);
        Assert.Equal("2 vulnerabilidades nuevas que atender", outside.Title);
        Assert.Equal("CVE-2026-0002 · explotada activamente (KEV)\nCVE-2026-0001 · crítica", outside.Body);
        Assert.Contains("openssh en srv-app-01 · corregida en 2", Assert.Single(_mail.Sent).Body);
        Assert.Contains("srv-app-01", Assert.Single(_desktop.Sent).Body);
        await Delivery().SendPendingAsync(Ct);
        Assert.Single(_telegram.Sent);
    }

    [Fact]
    public async Task RetriesLaterAndForgetsWhenSwitchedOff()
    {
        var id = await AssetAsync();
        await ApplyAsync(id, Defaults, true, true);
        var p = Defaults with { Desktop = false, Telegram = new(true, "1", false) };
        await p.SaveAsync(_settings, Ct);
        await ApplyAsync(id, p, true, true, F("CVE-2026-0001", Severity.Critical));

        _telegram.Failure = new(DeliveryErrorKind.RateLimited, TimeSpan.FromMinutes(30));
        await Delivery().SendPendingAsync(Ct);
        _telegram.Failure = null;
        _clock.Now = Start.AddMinutes(29);
        await Delivery().SendPendingAsync(Ct);
        Assert.Empty(_telegram.Sent);
        var failed = (await new AlertStore(_env.Database, _clock).GetAsync(false, 10, Ct)).Single().Deliveries.Single();
        Assert.Equal((1, DeliveryErrorKind.RateLimited), (failed.Attempts, failed.LastError));
        _clock.Now = Start.AddMinutes(31);
        await Delivery().SendPendingAsync(Ct);
        Assert.Single(_telegram.Sent);

        await ApplyAsync(id, p, true, true, F("CVE-2026-0002", Severity.Critical));
        await Defaults.SaveAsync(_settings, Ct);
        await Delivery().SendPendingAsync(Ct);
        await p.SaveAsync(_settings, Ct);
        await Delivery().SendPendingAsync(Ct);
        Assert.Single(_telegram.Sent);
    }

    [Fact]
    public void WaitsLongerAfterEachFailure() =>
        Assert.Equal([5, 10, 20, 360, 360], new[] { 1, 2, 3, 8, 12 }.Select(n => (int)DeliveryService.Backoff(n).TotalMinutes));

    [Fact]
    public void LongListsAreCut()
    {
        var alerts = Enumerable.Range(1, 30).Select(i => new Alert { Name = $"CVE-2026-{i:0000}", Severity = Severity.Critical, AssetName = "a", Package = "p" }).ToList();
        var message = AlertMessage.Build(alerts, true, 4);
        Assert.Equal(5, message.Body.Split('\n').Length);
        Assert.EndsWith("Y 26 más. Abre CentinelaCVE para verlas.", message.Body);
    }

    [Fact]
    public async Task ReadStateIsKept()
    {
        var id = await AssetAsync();
        await ApplyAsync(id, Defaults, true, true);
        await ApplyAsync(id, Defaults, true, true, F("CVE-2026-0001", Severity.Critical), F("CVE-2026-0002", Severity.Critical));
        var store = new AlertStore(_env.Database, _clock);
        await store.MarkReadAsync((await store.GetAsync(true, 10, Ct))[0].Id, Ct);
        Assert.Equal(1, await store.CountUnreadAsync(Ct));
        Assert.Single(await store.GetAsync(true, 10, Ct));
        await store.MarkReadAsync(null, Ct);
        Assert.Equal(0, await store.CountUnreadAsync(Ct));
        Assert.Equal(2, (await store.GetAsync(false, 10, Ct)).Count);
    }

    // Telegram

    private const string Token = "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef";
    private static readonly Preferences WithTelegram = Defaults with { Telegram = new(true, "-100123", false) };

    [Fact]
    public async Task TelegramSendsPlainTextToTheChat()
    {
        _secrets.Values[SecretNames.TelegramToken] = Token;
        string? body = null;
        _env.Server.Routes[$"https://api.telegram.org/bot{Token}/sendMessage"] = r =>
        {
            body = r.Content!.ReadAsStringAsync().Result;
            return new(HttpStatusCode.OK);
        };
        await new TelegramChannel(new HttpClient(_env.Server), _secrets).SendAsync(new("T", "<b>"), WithTelegram, Ct);
        using var json = System.Text.Json.JsonDocument.Parse(body!);
        Assert.Equal("-100123", json.RootElement.GetProperty("chat_id").GetString());
        Assert.Equal("T\n\n<b>", json.RootElement.GetProperty("text").GetString());
        Assert.False(json.RootElement.TryGetProperty("parse_mode", out _));
    }

    [Theory]
    [InlineData(429, """{"ok":false,"parameters":{"retry_after":40}}""", DeliveryErrorKind.RateLimited, 40)]
    [InlineData(429, "nada", DeliveryErrorKind.RateLimited, null)]
    [InlineData(401, "{}", DeliveryErrorKind.Credentials, null)]
    [InlineData(400, "{}", DeliveryErrorKind.Rejected, null)]
    [InlineData(502, "", DeliveryErrorKind.Network, null)]
    public async Task TelegramFailuresNeverCarryTheToken(int status, string body, DeliveryErrorKind kind, int? wait)
    {
        _secrets.Values[SecretNames.TelegramToken] = Token;
        _env.Server.Routes[$"https://api.telegram.org/bot{Token}/sendMessage"] = _ => new((HttpStatusCode)status) { Content = new StringContent(body) };
        var e = await Assert.ThrowsAsync<DeliveryException>(() => new TelegramChannel(new HttpClient(_env.Server), _secrets).SendAsync(new("T", "B"), WithTelegram, Ct));
        Assert.Equal((kind, wait), (e.Kind, (int?)e.RetryAfter?.TotalSeconds));
        Assert.DoesNotContain(Token, e.ToString());
    }

    [Fact]
    public async Task TelegramNeedsAnOpenKeyringAndAValidToken()
    {
        var channel = new TelegramChannel(new HttpClient(_env.Server), _secrets);
        _secrets.Values[SecretNames.TelegramToken] = "x/../../y";
        Assert.Equal(DeliveryErrorKind.NotConfigured, (await Assert.ThrowsAsync<DeliveryException>(() => channel.SendAsync(new("T", "B"), WithTelegram, Ct))).Kind);
        _secrets.Locked = true;
        Assert.Equal(DeliveryErrorKind.Keyring, (await Assert.ThrowsAsync<DeliveryException>(() => channel.SendAsync(new("T", "B"), WithTelegram, Ct))).Kind);
        Assert.Empty(_env.Server.Requests);
    }

    [Theory]
    [InlineData("""{"ok":true,"result":[{"update_id":1,"message":{"chat":{"id":7}}},{"update_id":2,"message":{"chat":{"id":-1009}}},{"update_id":3,"my_chat_member":{}}]}""", "-1009")]
    [InlineData("""{"ok":true,"result":[]}""", null)]
    public async Task FindsTheChatOfTheUser(string body, string? chat)
    {
        _env.Server.Serve($"https://api.telegram.org/bot{Token}/getUpdates", body);
        Assert.Equal(chat, await new TelegramChannel(new HttpClient(_env.Server), _secrets).FindChatAsync(Token, Ct));
    }

    // Mail

    [Fact]
    public async Task MailNeverSendsThePasswordWithoutEncryption()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var received = new StringBuilder();
        var server = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync(Ct);
            using var reader = new StreamReader(client.GetStream(), Encoding.ASCII);
            await using var writer = new StreamWriter(client.GetStream(), Encoding.ASCII) { AutoFlush = true, NewLine = "\r\n" };
            await writer.WriteLineAsync("220 test");
            while (await reader.ReadLineAsync(Ct) is { } line)
            {
                received.AppendLine(line);
                await writer.WriteLineAsync(line.StartsWith("EHLO", StringComparison.Ordinal) ? "250-test\r\n250 AUTH PLAIN LOGIN" : "221 bye");
                if (line == "QUIT") break;
            }
        }, Ct);
        _secrets.Values[SecretNames.MailPassword] = "secreta";
        var p = Defaults with { Mail = new(true, "127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, "ana@example.org", "", "b@example.org", false) };
        var e = await Assert.ThrowsAsync<DeliveryException>(() => new MailChannel(_secrets).SendAsync(new("T", "B"), p, Ct));
        await server.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        Assert.Equal(DeliveryErrorKind.Encryption, e.Kind);
        Assert.DoesNotContain("AUTH", received.ToString());
        Assert.DoesNotContain(Environment.MachineName, received.ToString());
    }

    [Fact]
    public void MailDoesNotRevealTheComputer()
    {
        var mail = MailChannel.Compose(new("Título", "Cuerpo"), new(true, "h", 587, "ana@example.org", "", "b@example.org", false));
        Assert.Equal("CentinelaCVE: Título", mail.Subject);
        Assert.Equal("ana@example.org", mail.From.Mailboxes.Single().Address);
        Assert.DoesNotContain(Environment.MachineName, mail.ToString());
    }

    [Theory]
    [InlineData("smtp.example.org", 587, "a@example.org", "b@example.org", true)]
    [InlineData("", 587, "a@example.org", "b@example.org", false)]
    [InlineData("smtp example", 587, "a@example.org", "b@example.org", false)]
    [InlineData("smtp.example.org", 0, "a@example.org", "b@example.org", false)]
    [InlineData("smtp.example.org", 587, "", "b@example.org", false)]
    public void ChecksTheMailSettings(string host, int port, string from, string to, bool valid) =>
        Assert.Equal(valid, MailChannel.IsValid(new(true, host, port, "", from, to, false)));

    // Agent and cycle

    [Fact]
    public async Task InstallsAndRemovesTheUserService()
    {
        var folder = Path.Combine(_env.Paths.Root, "units");
        var calls = new List<string>();
        var result = 0;
        var agent = new AgentInstaller(folder, "/opt/con espacio/100%$/agente", (a, _) => { calls.Add(string.Join(' ', a)); return Task.FromResult(result); });
        await agent.EnableAsync(Ct);
        Assert.True(agent.IsInstalled);
        Assert.Contains("ExecStart=\"/opt/con espacio/100%%$$/agente\"\n", await File.ReadAllTextAsync(Path.Combine(folder, "centinelacve-agent.service"), Ct));
        Assert.Contains("ConditionPathExists=/opt/con espacio/100%%$/agente\n", agent.ServiceUnit());
        Assert.Contains("\nNoNewPrivileges=yes\n", agent.ServiceUnit());
        // Mounting an AppImage needs a program with its own privileges.
        var image = new AgentInstaller(folder, "/opt/C.AppImage", isAppImage: true).ServiceUnit();
        Assert.Contains("ExecStart=\"/opt/C.AppImage\" --agent\n", image);
        Assert.DoesNotContain("NoNewPrivileges=", image);
        Assert.Equal(["daemon-reload", "enable --now centinelacve-agent.timer"], calls);
        calls.Clear();
        await agent.RefreshAsync(Ct);
        Assert.Empty(calls);
        await agent.DisableAsync(Ct);
        Assert.Equal(["disable --now centinelacve-agent.timer", "daemon-reload"], calls);
        Assert.Empty(Directory.GetFiles(folder));

        result = 1;
        await Assert.ThrowsAsync<AgentUnavailableException>(() => agent.EnableAsync(Ct));
        Assert.False(agent.IsInstalled);
    }

    [Fact]
    public async Task InstallsAndRemovesTheWindowsTask()
    {
        var folder = Path.Combine(_env.Paths.Root, "task");
        var file = Path.Combine(folder, "agent-task.xml");
        var calls = new List<string>();
        var result = 0;
        WindowsTaskInstaller For(string program) => new(folder, program, (a, _) => { calls.Add(a[0]); return Task.FromResult(result); });
        var agent = For(@"C:\Tom & Ana\CentinelaCVE.exe");
        await agent.EnableAsync(Ct);
        Assert.True(agent.IsInstalled);
        XNamespace ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";
        var task = XDocument.Load(file);
        Assert.Equal((@"C:\Tom & Ana\CentinelaCVE.exe", "--agent"), (task.Descendants(ns + "Command").Single().Value, task.Descendants(ns + "Arguments").Single().Value));
        Assert.Equal("LeastPrivilege", task.Descendants(ns + "RunLevel").Single().Value);
        await agent.RefreshAsync(Ct);
        Assert.Equal(["/Create", "/Query"], calls);
        // Moved to another folder.
        await For(@"D:\CentinelaCVE.exe").RefreshAsync(Ct);
        Assert.Equal(["/Create", "/Query", "/Query", "/Create"], calls);
        await agent.DisableAsync(Ct);
        Assert.False(agent.IsInstalled);

        await agent.EnableAsync(Ct);
        result = 1; // Removed by hand in the Task Scheduler.
        await agent.RefreshAsync(Ct);
        Assert.False(agent.IsInstalled);
        await Assert.ThrowsAsync<AgentUnavailableException>(() => agent.EnableAsync(Ct));
        Assert.False(agent.IsInstalled);
    }

    [Theory]
    [InlineData(6, 5.9, SyncErrorKind.None, false)]
    [InlineData(6, 6, SyncErrorKind.None, true)]
    [InlineData(24, 1, SyncErrorKind.Network, true)]
    [InlineData(0, 900, SyncErrorKind.None, false)]
    public async Task SynchronizesWhenItIsTime(int hours, double passed, SyncErrorKind error, bool due)
    {
        await _env.Database.InitializeAsync(Ct);
        var cycle = Cycle(new LocalScanner(Path.Combine(_env.Paths.Root, "root"), _ => Task.FromResult<string?>(null)));
        await (Defaults with { SyncHours = hours }).SaveAsync(_settings, Ct);
        Assert.False(await cycle.IsDueAsync(Ct)); // The first download is always started by hand.
        await using (var db = _env.Database.OpenCatalog())
        {
            db.Sources.Add(new SourceState { Source = SourceIds.CveList, LastSuccessAt = Start, LastAttemptAt = Start, LastError = error });
            await db.SaveChangesAsync(Ct);
        }

        _clock.Now = Start.AddHours(passed);
        Assert.Equal(due, await cycle.IsDueAsync(Ct));
    }

    private UpdateCycle Cycle(LocalScanner scanner)
    {
        var platforms = new PlatformSources(_env.Http, _env.Paths, _settings, _clock);
        var inventory = new InventoryStore(_env.Database, new VulnerabilityChecker(_env.Database), platforms, _settings, _clock);
        return new UpdateCycle(_env.Database, new SyncService(_env.Database, _env.Paths, _clock), platforms, scanner, inventory, Delivery(), new CentinelaCVE.Infrastructure.News.NewsService(_env.Database, _env.Http, _settings, _clock), _settings, _clock);
    }

    [Fact]
    public async Task TheCycleRescansAndAnnouncesWhatChanged()
    {
        await _env.Database.InitializeAsync(Ct);
        _env.Server.Serve("https://security-metadata.canonical.com/oval/com.ubuntu.jammy.cve.oval.xml.bz2", TestEnvironment.Fixture("ubuntu-jammy.oval.xml.bz2"));
        var root = Path.Combine(_env.Paths.Root, "root");
        Directory.CreateDirectory(Path.Combine(root, "etc"));
        Directory.CreateDirectory(Path.Combine(root, "var/lib/dpkg"));
        await File.WriteAllTextAsync(Path.Combine(root, "etc/os-release"), "ID=ubuntu\nVERSION_ID=22.04\n", Ct);
        Task InstallAsync(string version) => File.WriteAllTextAsync(Path.Combine(root, "var/lib/dpkg/status"), $"Package: openssh-server\nStatus: install ok installed\nSource: openssh\nVersion: {version}\n", Ct);
        var scanner = new LocalScanner(root, _ => Task.FromResult<string?>(null));
        var cycle = Cycle(scanner);
        await (Defaults with { Level = AlertLevel.High }).SaveAsync(_settings, Ct);

        await InstallAsync("1:8.9p1-3ubuntu0.10");
        var platforms = new PlatformSources(_env.Http, _env.Paths, _settings, _clock);
        var scan = await scanner.ScanAsync(null, Ct);
        await new InventoryStore(_env.Database, new VulnerabilityChecker(_env.Database), platforms, _settings, _clock)
            .SaveAsync(new(null, scan.Host, scan.System, scan.Platform, scan.Packages), AssetOrigin.Scan, Ct);
        await cycle.RunAsync(ct: Ct);
        Assert.Empty(_desktop.Sent);

        await using (var connection = await _env.Database.OpenCatalogConnectionAsync(Ct))
        await using (var writer = new CatalogWriter(connection)) writer.Upsert([CveListParser.Parse(TestEnvironment.Fixture("CVE-2024-6387.json"))!]);
        await InstallAsync("1:8.9p1-3ubuntu0.7");
        await cycle.RunAsync(ct: Ct);
        await using var db = _env.Database.OpenUser();
        Assert.Equal("CVE-2024-6387", (await db.KnownFindings.SingleAsync(Ct)).Name);
        Assert.Contains("CVE-2024-6387 · alta · openssh en ", Assert.Single(_desktop.Sent).Body);
        await cycle.RunAsync(ct: Ct);
        Assert.Single(_desktop.Sent);
    }

    [Fact]
    public async Task ALeftoverMigrationLockDoesNotBlockTheStart()
    {
        await using (var db = _env.Database.OpenUser())
        {
            await db.Database.ExecuteSqlRawAsync("CREATE TABLE __EFMigrationsLock (Id INTEGER PRIMARY KEY, Timestamp TEXT NOT NULL); INSERT INTO __EFMigrationsLock VALUES (1, '2026-01-01')", Ct);
        }

        await Task.WhenAll(_env.Database.InitializeAsync(Ct), new Database(_env.Paths).InitializeAsync(Ct)).WaitAsync(TimeSpan.FromSeconds(20), Ct);
    }

    [Fact]
    public async Task PreferencesSurviveAndBadValuesFallBack()
    {
        await _env.Database.InitializeAsync(Ct);
        var p = new Preferences(12, true, AlertLevel.High, false, new(true, "@canal", true), new(true, "h", 465, "u", "f", "t", true));
        await p.SaveAsync(_settings, Ct);
        Assert.Equal(p, await Preferences.LoadAsync(_settings, Ct));
        await _settings.SetAsync("sync.hours", "-3", Ct);
        await _settings.SetAsync("alert.level", "99", Ct);
        var read = await Preferences.LoadAsync(_settings, Ct);
        Assert.Equal((6, AlertLevel.Critical), (read.SyncHours, read.Level));
    }

    // NVD

    private const string NvdUrl = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-6387";

    [Fact]
    public async Task NvdIsStoredWithItsOwnAnalysisFirst()
    {
        await _env.Database.InitializeAsync(Ct);
        _secrets.Values[SecretNames.NvdKey] = "clave";
        string? key = null;
        var fixture = TestEnvironment.Fixture("nvd-CVE-2024-6387.json");
        _env.Server.Routes[NvdUrl] = r => { key = r.Headers.GetValues("apiKey").Single(); return new(HttpStatusCode.OK) { Content = new ByteArrayContent(fixture) }; };
        var lookup = new NvdLookup(_env.Http, _env.Database, _secrets, _clock);
        await lookup.FetchAsync(new CveId(2024, 6387), Ct);
        await lookup.FetchAsync(new CveId(2024, 6387), Ct);
        await using var db = _env.Database.OpenCatalog();
        var n = await db.NvdRecords.SingleAsync(Ct);
        Assert.Equal((8.1, "3.1", "nvd@nist.gov", "clave"), (n.Score!.Value, n.CvssVersion, n.CvssSource, key));
        Assert.Contains("CWE-362", n.Weaknesses);
        Assert.StartsWith("cpe:2.3:", n.Cpes);
    }

    [Fact]
    public async Task NvdWithoutAnalysisLeavesTheGaps()
    {
        var n = NvdLookup.Parse("""{"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","vulnStatus":"Awaiting Analysis","metrics":{}}}]}"""u8.ToArray(), new CveId(2026, 1))!;
        Assert.Equal((null, "", ""), (n.Score, n.Weaknesses, n.Cpes));
        Assert.Null(NvdLookup.Parse("""{"vulnerabilities":[{"cve":{"id":"CVE-2026-0002"}}]}"""u8.ToArray(), new CveId(2026, 1)));
        _env.Server.Routes[NvdUrl] = _ => new(HttpStatusCode.Forbidden);
        await Assert.ThrowsAsync<RateLimitedException>(() => new NvdLookup(_env.Http, _env.Database, _secrets, _clock).FetchAsync(new CveId(2024, 6387), Ct));
    }

    [Fact]
    public async Task NvdTellsAWrongKeyFromAFailure()
    {
        var lookup = new NvdLookup(_env.Http, _env.Database, _secrets, _clock);
        _secrets.Values[SecretNames.NvdKey] = "mala";
        await Assert.ThrowsAsync<InvalidKeyException>(() => lookup.FetchAsync(new CveId(2024, 6387), Ct));
        _secrets.Locked = true;
        await Assert.ThrowsAsync<HttpRequestException>(() => lookup.FetchAsync(new CveId(2024, 6387), Ct));
    }

    [Fact]
    public void EveryMessageExists()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(root.FullName, "CentinelaCVE.slnx"))) root = root.Parent!;
        var folder = Path.Combine(root.FullName, "src", "CentinelaCVE.Infrastructure");
        var known = XDocument.Load(Path.Combine(folder, "Localization", "Messages.resx")).Descendants("data").Select(d => d.Attribute("name")!.Value).Order();
        var used = new[] { "Alerts", "Agent" }.SelectMany(f => Directory.EnumerateFiles(Path.Combine(folder, f))).SelectMany(f => Regex.Matches(File.ReadAllText(f), "\"((?:Alert|Unit)_\\w+)\"")).Select(m => m.Groups[1].Value).Distinct().Order();
        Assert.Equal(known, used);
    }
}
