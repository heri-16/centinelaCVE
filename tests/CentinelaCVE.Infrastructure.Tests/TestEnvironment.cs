using System.IO.Compression;
using System.Net;
using System.Text;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Sources;

namespace CentinelaCVE.Infrastructure.Tests;

public sealed class TestEnvironment : IDisposable
{
    public AppPaths Paths { get; } = new(Path.Combine(Path.GetTempPath(), "centinela-" + Guid.NewGuid().ToString("N")));
    public Database Database { get; }
    public FakeServer Server { get; } = new();
    public HttpFetcher Http { get; }

    public TestEnvironment()
    {
        Database = new Database(Paths);
        Http = new HttpFetcher(new HttpClient(Server));
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(Paths.Root, true);
    }

    public static byte[] Fixture(string name) => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Fixtures", name));

    public static byte[] Zip(params (string Name, byte[] Data)[] files)
    {
        using var stream = new MemoryStream();
        using (var zip = new ZipArchive(stream, ZipArchiveMode.Create, true))
        {
            foreach (var (name, data) in files)
            {
                using var entry = zip.CreateEntry(name).Open();
                entry.Write(data);
            }
        }

        return stream.ToArray();
    }

    public static byte[] Record(string id, string product = "Widget", string versions = """{"version":"1.0","lessThan":"2.0","status":"affected","versionType":"semver"}""",
        double score = 5, string state = "PUBLISHED", string title = "Fallo") => Encoding.UTF8.GetBytes($$"""
        {"cveMetadata":{"cveId":"{{id}}","state":"{{state}}","assignerShortName":"acme","datePublished":"2026-01-02T03:04:05.000Z"},
         "containers":{"cna":{"title":"{{title}}","descriptions":[{"lang":"en","value":"Issue in {{product}}"}],
          "rejectedReasons":[{"lang":"en","value":"Duplicate"}],
          "affected":[{"vendor":"Acme","product":"{{product}}","defaultStatus":"unaffected","versions":[{{versions}}]}],
          "metrics":[{"cvssV3_1":{"baseScore":{{score.ToString(System.Globalization.CultureInfo.InvariantCulture)}},"vectorString":"CVSS:3.1/X"} }],
          "references":[{"url":"https://example.org/a"},{"url":"javascript:alert(1)"},{"url":"file:///etc/passwd"}]} } }
        """);
}

public sealed class FakeServer : HttpMessageHandler
{
    public Dictionary<string, Func<HttpRequestMessage, HttpResponseMessage>> Routes { get; } = [];
    public List<string> Requests { get; } = [];

    public void Serve(string url, byte[] body, string? etag = null) => Routes[url] = request =>
    {
        if (etag is not null && request.Headers.IfNoneMatch.Any(t => t.ToString() == etag)) return new(HttpStatusCode.NotModified);
        var from = (int)(request.Headers.Range?.Ranges.Single().From ?? 0);
        var response = new HttpResponseMessage(from > 0 ? HttpStatusCode.PartialContent : HttpStatusCode.OK) { Content = new ByteArrayContent(body[from..]) };
        if (etag is not null) response.Headers.TryAddWithoutValidation("ETag", etag);
        return response;
    };

    public void Serve(string url, string body, string? etag = null) => Serve(url, Encoding.UTF8.GetBytes(body), etag);

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var url = request.RequestUri!.AbsoluteUri;
        lock (Requests) Requests.Add(url);
        var response = Routes.TryGetValue(url, out var route) ? route(request) : new HttpResponseMessage(HttpStatusCode.NotFound);
        response.RequestMessage = request;
        return Task.FromResult(response);
    }
}

public sealed class FixedClock(DateTime utc) : TimeProvider
{
    public DateTime Now { get; set; } = utc;
    public override DateTimeOffset GetUtcNow() => new(DateTime.SpecifyKind(Now, DateTimeKind.Utc));
}
