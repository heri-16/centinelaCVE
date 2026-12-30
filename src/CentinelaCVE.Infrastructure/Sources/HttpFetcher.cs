using System.Net;
using System.Net.Http.Headers;

namespace CentinelaCVE.Infrastructure.Sources;

public sealed class RateLimitedException() : Exception("The source is limiting requests");

public sealed record FetchResult(byte[] Content, string? ETag, DateTimeOffset? LastModified);

/// <summary>Bounded, resumable HTTPS downloads. Sends no data about the user or the inventory.</summary>
public sealed class HttpFetcher(HttpClient client)
{
    private const string DatePrefix = "date:";
    private static readonly TimeSpan Stall = TimeSpan.FromSeconds(60);

    public static HttpClient CreateClient()
    {
        var client = new HttpClient(new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Brotli,
            ConnectTimeout = TimeSpan.FromSeconds(20),
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        });
        client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("CentinelaCVE", "1.2"));
        return client;
    }

    /// <summary>Returns null when the server answers that <paramref name="etag"/> is still current.</summary>
    public async Task<FetchResult?> GetAsync(string url, long maxBytes, string? etag = null, CancellationToken ct = default, (string Name, string Value)? header = null)
    {
        using var response = await SendAsync(url, etag, null, ct, header);
        if (response.StatusCode == HttpStatusCode.NotModified) return null;
        Check(response);
        using var buffer = new MemoryStream();
        await using var body = await response.Content.ReadAsStreamAsync(ct);
        await CopyAsync(body, buffer, maxBytes, null, ct);
        // Some servers send no ETag; their date serves the same purpose.
        var modified = response.Content.Headers.LastModified;
        var tag = response.Headers.ETag?.ToString() ?? (modified is { } m ? DatePrefix + m.ToString("R") : null);
        return new FetchResult(buffer.ToArray(), tag, modified);
    }

    /// <summary>Opens a body to be read only as far as needed.</summary>
    public async Task<Stream> OpenAsync(string url, CancellationToken ct)
    {
        var response = await SendAsync(url, null, null, ct);
        Check(response);
        return await response.Content.ReadAsStreamAsync(ct);
    }

    /// <summary>Downloads to <paramref name="path"/>, continuing a previous partial download of the same URL.</summary>
    public async Task DownloadAsync(string url, string path, long maxBytes, IProgress<(long Done, long? Total)>? progress, CancellationToken ct)
    {
        if (File.Exists(path)) return;
        var part = path + ".part";
        var offset = File.Exists(part) ? new FileInfo(part).Length : 0;
        using var response = await SendAsync(url, null, offset > 0 ? offset : null, ct);
        if (response.StatusCode == HttpStatusCode.RequestedRangeNotSatisfiable)
        {
            File.Delete(part);
            throw new HttpRequestException("The partial download no longer matches", null, response.StatusCode);
        }

        Check(response);
        if (response.StatusCode != HttpStatusCode.PartialContent) offset = 0;
        var total = response.Content.Headers.ContentLength + offset;
        if (total > maxBytes) throw new InvalidDataException("Download larger than allowed");
        if (total is { } size && new DriveInfo(Path.GetDirectoryName(Path.GetFullPath(path))!).AvailableFreeSpace < size - offset + 200_000_000)
            throw new InsufficientDiskSpaceException();

        await using (var file = new FileStream(part, offset > 0 ? FileMode.Append : FileMode.Create, FileAccess.Write, FileShare.None))
        await using (var body = await response.Content.ReadAsStreamAsync(ct))
        {
            await CopyAsync(body, file, maxBytes - offset, n => progress?.Report((offset + n, total)), ct);
            if (total is not null && file.Length != total) throw new HttpRequestException("Incomplete download");
        }

        File.Move(part, path, true);
    }

    private async Task<HttpResponseMessage> SendAsync(string url, string? etag, long? from, CancellationToken ct, (string Name, string Value)? header = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, url);
        if (request.RequestUri is not { Scheme: "https" }) throw new ArgumentException("Only HTTPS is allowed", nameof(url));
        if (etag?.StartsWith(DatePrefix, StringComparison.Ordinal) == true) request.Headers.TryAddWithoutValidation("If-Modified-Since", etag[DatePrefix.Length..]);
        else if (etag is not null) request.Headers.TryAddWithoutValidation("If-None-Match", etag);
        if (header is { } h) request.Headers.TryAddWithoutValidation(h.Name, h.Value);
        if (from is not null) request.Headers.Range = new RangeHeaderValue(from, null);
        return await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
    }

    private static void Check(HttpResponseMessage response)
    {
        if (response.StatusCode is HttpStatusCode.TooManyRequests
            // NVD answers 403 when the limit is exceeded.
            || (response.StatusCode == HttpStatusCode.Forbidden && response.RequestMessage?.RequestUri?.Host == "services.nvd.nist.gov")
            || (response.StatusCode == HttpStatusCode.Forbidden && response.Headers.TryGetValues("x-ratelimit-remaining", out var left) && left.FirstOrDefault() == "0"))
        {
            throw new RateLimitedException();
        }

        response.EnsureSuccessStatusCode();
    }

    private static async Task CopyAsync(Stream from, Stream to, long maxBytes, Action<long>? report, CancellationToken ct)
    {
        var buffer = new byte[128 * 1024];
        long done = 0, reported = 0;
        using var stall = CancellationTokenSource.CreateLinkedTokenSource(ct);
        while (true)
        {
            stall.CancelAfter(Stall);
            int read;
            try { read = await from.ReadAsync(buffer, stall.Token); }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new HttpRequestException("The download stalled"); }
            if (read == 0) break;
            if ((done += read) > maxBytes) throw new InvalidDataException("Response larger than allowed");
            await to.WriteAsync(buffer.AsMemory(0, read), ct);
            if (done - reported < 1_000_000) continue;
            reported = done;
            report?.Invoke(done);
        }

        report?.Invoke(done);
    }
}

public sealed class InsufficientDiskSpaceException() : IOException("Not enough disk space");
