using System.Net;
using System.Text;
using System.Text.Json;
using CentinelaCVE.Core.Verdicts;
using CentinelaCVE.Infrastructure.Assistant;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.News;
using CentinelaCVE.Infrastructure.Secrets;
using CentinelaCVE.Infrastructure.Settings;
using Microsoft.EntityFrameworkCore;

namespace CentinelaCVE.Infrastructure.Tests;

public sealed class NewsAndAssistantTests : IDisposable
{
    private const string Incibe = "https://www.incibe.es/incibe-cert/alerta-temprana/avisos/feed";
    private readonly TestEnvironment _env = new();
    private readonly FixedClock _clock = new(new DateTime(2026, 12, 30, 21, 0, 0));
    private readonly FakeSecrets _secrets = new();
    private readonly SettingsStore _settings;
    private readonly NewsService _news;
    private readonly AssistantService _assistant;

    public NewsAndAssistantTests()
    {
        _settings = new SettingsStore(_env.Database);
        _news = new NewsService(_env.Database, _env.Http, _settings, _clock);
        _assistant = new AssistantService(_settings, _secrets, new HttpClient(_env.Server));
    }

    public void Dispose() => _env.Dispose();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static byte[] Rss(params string[] items) => Encoding.UTF8.GetBytes($"<rss version='2.0'><channel><title>Canal</title>{string.Concat(items.Select(i => $"<item>{i}</item>"))}</channel></rss>");

    // News

    [Theory]
    [InlineData("feed-cisa.xml", "All CISA Advisories", "CISA Adds Eight Known Exploited Vulnerabilities to Catalog", "2026-12-30T12:00:00")]
    [InlineData("feed-incibe.xml", "Avisos INCIBE-CERT", "Múltiples vulnerabilidades en productos de PaperCut", "2026-12-30T08:28:18")]
    [InlineData("feed-debian.xml", "Debian Security", "DSA-6739-1 linux - security update", "2026-12-30T00:00:00")]
    [InlineData("feed-projectzero.xml", "Project Zero", "Concurrency in the Linux IP stack using RSS and IP fragmentation", "2026-12-18T08:00:00")]
    public void ReadsRealFeeds(string file, string title, string first, string date)
    {
        var (name, entries) = FeedParser.Parse(TestEnvironment.Fixture(file), "https://example.org/");
        Assert.Equal(title, name);
        Assert.Equal(3, entries.Count);
        Assert.Equal((first, DateTime.Parse(date, System.Globalization.CultureInfo.InvariantCulture)), (entries[0].Title, entries[0].PublishedAt!.Value));
        Assert.All(entries, e => Assert.StartsWith("https://", e.Url));
    }

    [Fact]
    public void KeepsOnlySafeHeadlines()
    {
        var (_, entries) = FeedParser.Parse(Rss(
            "<title>a</title><link>javascript:alert(1)</link>", "<title>b</title><link>file:///etc/passwd</link>", "<link>https://e.org/sin-titulo</link>",
            "<title>&lt;b&gt;Uno&lt;/b&gt; &amp;amp; dos</title><link>/relativa</link><pubDate>Thu, 1 Jan 2026 10:00:00 EST</pubDate>"), "https://e.org/feed");
        Assert.Equal(new FeedEntry("Uno & dos", "https://e.org/relativa", new DateTime(2026, 1, 1, 15, 0, 0)), Assert.Single(entries));
    }

    [Theory]
    [InlineData("<html/>")]
    [InlineData("no es xml")]
    [InlineData("<!DOCTYPE rss [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><rss><channel><item><title>&x;</title><link>https://e.org</link></item></channel></rss>")]
    public void RejectsWhatIsNotAFeed(string text) => Assert.Throws<InvalidDataException>(() => FeedParser.Parse(Encoding.UTF8.GetBytes(text), "https://e.org"));

    [Fact]
    public async Task RefreshesOnlyWhatIsDueAndKeepsTheOldOnFailure()
    {
        await _env.Database.InitializeAsync(Ct);
        _env.Server.Serve(Incibe, TestEnvironment.Fixture("feed-incibe.xml"));
        await _news.RefreshIfDueAsync(Ct);
        Assert.Equal(2, _env.Server.Requests.Count); // The suggestions that are off are not asked for.
        Assert.Equal(3, (await _news.GetAsync(50, Ct)).Count);
        await _news.RefreshIfDueAsync(Ct);
        Assert.Equal(2, _env.Server.Requests.Count);

        _clock.Now = _clock.Now.AddHours(7);
        _env.Server.Routes.Clear();
        await _news.RefreshIfDueAsync(Ct);
        Assert.Equal(4, _env.Server.Requests.Count);
        Assert.Equal(3, (await _news.GetAsync(50, Ct)).Count);
        Assert.Equal(SyncErrorKind.Network, (await _news.GetFeedsAsync(Ct)).Single(f => f.Url == Incibe).LastError);

        await _news.EnableAsync((await _news.GetFeedsAsync(Ct)).Single(f => f.Url == Incibe).Id, false, Ct);
        Assert.Empty(await _news.GetAsync(50, Ct));
        await _settings.SetAsync("sync.hours", "0", Ct);
        _clock.Now = _clock.Now.AddDays(9);
        await _news.RefreshIfDueAsync(Ct);
        Assert.Equal(4, _env.Server.Requests.Count);
    }

    [Fact]
    public async Task OldHeadlinesLeaveAndFutureDatesDoNotStayOnTop()
    {
        await _env.Database.InitializeAsync(Ct);
        const string url = "https://e.org/feed";
        _env.Server.Serve(url, Rss("<title>futuro</title><link>https://e.org/1</link><pubDate>Fri, 1 Jan 2038 00:00:00 GMT</pubDate>", "<title>viejo</title><link>https://e.org/2</link>"));
        Assert.True(await _news.AddAsync(url, Ct));
        Assert.False(await _news.AddAsync(url, Ct));
        Assert.Equal(_clock.Now, (await _news.GetAsync(5, Ct)).Single(h => h.Title == "futuro").PublishedAt);
        _env.Server.Serve(url, Rss("<title>nuevo</title><link>https://e.org/3</link>"));
        await _news.RefreshAsync(TimeSpan.Zero, Ct);
        Assert.Equal("nuevo", Assert.Single(await _news.GetAsync(5, Ct)).Title);
    }

    [Fact]
    public async Task AServerThatStopsHalfwayDoesNotHoldBackTheOthers()
    {
        await _env.Database.InitializeAsync(Ct);
        _env.Server.Serve(Incibe, TestEnvironment.Fixture("feed-incibe.xml"));
        _env.Server.Routes["https://www.cisa.gov/cybersecurity-advisories/all.xml"] = _ => new(HttpStatusCode.OK) { Content = new StreamContent(new StalledStream()) };
        await new NewsService(_env.Database, _env.Http, _settings, _clock, TimeSpan.FromMilliseconds(200)).RefreshAsync(TimeSpan.Zero, Ct).WaitAsync(TimeSpan.FromSeconds(10), Ct);
        Assert.Equal(3, (await _news.GetAsync(50, Ct)).Count);
        Assert.Equal(SyncErrorKind.Network, (await _news.GetFeedsAsync(Ct)).Single(f => f.Title == "CISA").LastError);
    }

    private sealed class StalledStream : MemoryStream
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            await Task.Delay(Timeout.Infinite, ct);
            return 0;
        }
    }

    // Reading the question

    private static string Reply(string platform = "", string package = "", string version = "", string cve = "") => JsonSerializer.Serialize(new { platform, package, version, cve });

    [Fact]
    public void DropsAnInventedVersionAndMarksTheRest()
    {
        var i = AssistantService.Read(Reply("ubuntu:22.04", "openssh-server", "1:8.9p1-3ubuntu0.10", "CVE-2024-6387"), "¿me afecta regreSSHion con ssh?");
        Assert.Null(i.Version);
        Assert.Equal(Guess.Platform | Guess.Package | Guess.Cve, i.Guessed);
        i = AssistantService.Read(Reply("ubuntu:22.04", "openssh-server", "1:8.9p1-3ubuntu0.10", "CVE-2024-6387"), "cve-2024-6387 en Ubuntu 22.04 con openssh-server 1:8.9p1-3ubuntu0.10");
        Assert.Equal(("1:8.9p1-3ubuntu0.10", Guess.None), (i.Version, i.Guessed));
        // "Ubuntu" alone does not say which release.
        Assert.Equal(Guess.Platform, AssistantService.Read(Reply("ubuntu:22.04", "curl"), "curl en ubuntu").Guessed);
        Assert.Equal(Guess.None, AssistantService.Read(Reply("debian:12", "curl"), "curl en debian bookworm").Guessed);
    }

    [Theory]
    [InlineData("{\"platform\":\"windows\",\"package\":\"a b\",\"cve\":\"CVE-1\",\"version\":3}")]
    [InlineData("{\"platform\":\"unknown\"}")]
    [InlineData("{}")]
    public void IgnoresFieldsThatAreNotValid(string reply) => Assert.True(AssistantService.Read(reply, "x").IsEmpty);

    [Theory]
    [InlineData("hola")]
    [InlineData("[1]")]
    public void RejectsARepliesWithoutShape(string reply) =>
        Assert.Equal(AssistantErrorKind.InvalidReply, Assert.Throws<AssistantException>(() => AssistantService.Read(reply, "x")).Kind);

    // Claude

    private const string ClaudeUrl = "https://api.anthropic.com/v1/messages";
    private string _headers = "";
    private string _body = "";

    private async Task UseClaudeAsync(string model, HttpStatusCode status, string body)
    {
        await _env.Database.InitializeAsync(Ct);
        await new AssistantOptions(AssistantProvider.Claude, model, AssistantOptions.DefaultOllama, "").SaveAsync(_settings, Ct);
        _secrets.Values[SecretNames.ClaudeKey] = "sk-ant-secreta";
        _env.Server.Routes[ClaudeUrl] = r =>
        {
            _headers = r.Headers.ToString(); // Read here: the SDK disposes the request.
            _body = r.Content!.ReadAsStringAsync().Result;
            return new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        };
    }

    private static string Message(string text, string stop = "end_turn") => JsonSerializer.Serialize(new
    {
        id = "msg_1", type = "message", role = "assistant", model = "claude-opus-5-6", stop_reason = stop, content = new[] { new { type = "text", text } }, usage = new { input_tokens = 1, output_tokens = 1 },
    });

    [Theory]
    [InlineData("claude-opus-5-6", true)]
    [InlineData("claude-haiku-5-5", false)]
    public async Task ClaudeReceivesOnlyTheQuestion(string model, bool fallback)
    {
        await UseClaudeAsync(model, HttpStatusCode.OK, Message(Reply("kali", "curl")));
        await using (var db = _env.Database.OpenUser())
        {
            db.Assets.Add(new Asset { Name = "equipo-privado" });
            await db.SaveChangesAsync(Ct);
        }

        var i = await _assistant.InterpretAsync("curl en kali", Ct);
        Assert.Equal(("kali", "curl"), (i.Platform!.Id, i.Package));
        Assert.Contains("Authorization: Bearer sk-ant-secreta", _headers);
        using var json = JsonDocument.Parse(_body);
        Assert.Equal(model, json.RootElement.GetProperty("model").GetString());
        Assert.Equal("json_schema", json.RootElement.GetProperty("output_config").GetProperty("format").GetProperty("type").GetString());
        Assert.Equal(fallback, json.RootElement.TryGetProperty("fallbacks", out _));
        Assert.DoesNotContain("equipo-privado", _body);
        Assert.DoesNotContain("sk-ant", _body);
    }

    [Theory]
    [InlineData(401, "authentication_error", "x", AssistantErrorKind.Credentials)]
    [InlineData(400, "invalid_request_error", "Your credit balance is too low", AssistantErrorKind.Credit)]
    [InlineData(404, "not_found_error", "x", AssistantErrorKind.ModelMissing)]
    [InlineData(400, "invalid_request_error", "x", AssistantErrorKind.InvalidReply)]
    public async Task ClaudeErrorsAreToldApart(int status, string type, string message, AssistantErrorKind kind)
    {
        await UseClaudeAsync("claude-opus-5-6", (HttpStatusCode)status, JsonSerializer.Serialize(new { type = "error", error = new { type, message } }));
        var e = await Assert.ThrowsAsync<AssistantException>(() => _assistant.InterpretAsync("pregunta privada", Ct));
        Assert.Equal(kind, e.Kind);
        Assert.DoesNotContain("privada", e.ToString());
    }

    [Theory]
    [InlineData("refusal", AssistantErrorKind.Refused)]
    [InlineData("max_tokens", AssistantErrorKind.InvalidReply)]
    public async Task ACutOrRefusedReplyIsNotUsed(string stop, AssistantErrorKind kind)
    {
        await UseClaudeAsync("claude-opus-5-6", HttpStatusCode.OK, Message(Reply("kali", "curl"), stop));
        Assert.Equal(kind, (await Assert.ThrowsAsync<AssistantException>(() => _assistant.InterpretAsync("x", Ct))).Kind);
    }

    [Theory]
    [InlineData(Verdict.InsufficientData, "InsufficientData", true)]
    [InlineData(Verdict.InsufficientData, "NotAffected", false)]
    [InlineData(null, "None", true)]
    [InlineData(null, "Vulnerable", false)]
    public async Task AnExplanationMustKeepTheVerdict(Verdict? verdict, string said, bool kept)
    {
        await UseClaudeAsync("claude-opus-5-6", HttpStatusCode.OK, Message(JsonSerializer.Serialize(new { verdict = said, explanation = "texto" })));
        Assert.Equal(kept ? "texto" : null, await _assistant.ExplainAsync(verdict, new Dictionary<string, string?> { ["package"] = "curl" }, "es", Ct));
    }

    [Fact]
    public async Task NothingIsSentUntilItIsConfigured()
    {
        await _env.Database.InitializeAsync(Ct);
        Assert.False(await _assistant.IsEnabledAsync(Ct));
        Assert.Equal(AssistantErrorKind.NotConfigured, (await Assert.ThrowsAsync<AssistantException>(() => _assistant.InterpretAsync("x", Ct))).Kind);
        await new AssistantOptions(AssistantProvider.Ollama, "claude-opus-5-6", "http://10.0.0.5:11434", "m").SaveAsync(_settings, Ct);
        Assert.Equal(AssistantErrorKind.NotConfigured, (await Assert.ThrowsAsync<AssistantException>(() => _assistant.InterpretAsync("x", Ct))).Kind);
        await new AssistantOptions(AssistantProvider.Claude, "claude-opus-5-6", "", "").SaveAsync(_settings, Ct);
        _secrets.Locked = true;
        Assert.Equal(AssistantErrorKind.Keyring, (await Assert.ThrowsAsync<AssistantException>(() => _assistant.InterpretAsync("x", Ct))).Kind);
        Assert.Empty(_env.Server.Requests);
    }

    [Theory]
    [InlineData("http://127.0.0.1:11434", true)]
    [InlineData("http://localhost:1", true)]
    [InlineData("http://localhost.example.org", false)]
    [InlineData("http://192.168.1.2:11434", false)]
    [InlineData("file:///x", false)]
    public void OllamaMustBeOnThisComputer(string url, bool ok) => Assert.Equal(ok, AssistantOptions.IsLocal(url));
}
