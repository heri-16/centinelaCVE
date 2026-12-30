using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Settings;
using CentinelaCVE.Infrastructure.Sources;
using CentinelaCVE.Infrastructure.Sync;
using Microsoft.EntityFrameworkCore;

namespace CentinelaCVE.Infrastructure.News;

public sealed record Headline(string Title, string Url, string Feed, DateTime? PublishedAt);

/// <summary>Headlines of the feeds the user chose. They inform; they never take part in a verdict or an alert.</summary>
public sealed class NewsService(Database database, HttpFetcher http, SettingsStore settings, TimeProvider clock, TimeSpan? limit = null)
{
    private const string SeededKey = "news.seeded";
    private const int MaxBytes = 15_000_000, MaxPerFeed = 60;

    /// <summary>Suggestions. Only the first two are on until the user decides.</summary>
    private static readonly (string Title, string Url, bool Enabled)[] Suggested =
    [
        ("INCIBE-CERT", "https://www.incibe.es/incibe-cert/alerta-temprana/avisos/feed", true),
        ("CISA", "https://www.cisa.gov/cybersecurity-advisories/all.xml", true),
        ("Ubuntu", "https://ubuntu.com/security/notices/rss.xml", false),
        ("Debian", "https://www.debian.org/security/dsa", false),
        ("Kali Linux", "https://www.kali.org/rss.xml", false),
    ];

    public async Task<IReadOnlyList<NewsFeed>> GetFeedsAsync(CancellationToken ct = default)
    {
        await using var db = database.OpenUser();
        if (await settings.GetAsync(SeededKey, ct) is null)
        {
            var known = await db.NewsFeeds.Select(f => f.Url).ToListAsync(ct);
            db.NewsFeeds.AddRange(Suggested.Where(s => !known.Contains(s.Url)).Select(s => new NewsFeed { Title = s.Title, Url = s.Url, IsEnabled = s.Enabled }));
            await db.SaveChangesAsync(ct);
            await settings.SetAsync(SeededKey, "1", ct);
        }

        return await db.NewsFeeds.AsNoTracking().OrderBy(f => f.Id).ToListAsync(ct);
    }

    public async Task<IReadOnlyList<Headline>> GetAsync(int limit, CancellationToken ct = default)
    {
        await using var db = database.OpenUser();
        return await db.NewsItems.Where(i => i.Feed!.IsEnabled).OrderByDescending(i => i.PublishedAt ?? i.FoundAt).ThenBy(i => i.Id).Take(limit)
            .Select(i => new Headline(i.Title, i.Url, i.Feed!.Title, i.PublishedAt)).ToListAsync(ct);
    }

    /// <summary>Downloads the feed before keeping it, so a wrong address is noticed at once.</summary>
    /// <returns>False when it was already in the list; it is switched on.</returns>
    public async Task<bool> AddAsync(string url, CancellationToken ct = default)
    {
        await GetFeedsAsync(ct);
        await using var db = database.OpenUser();
        if (await db.NewsFeeds.FirstOrDefaultAsync(f => f.Url == url, ct) is { } existing)
        {
            existing.IsEnabled = true;
            await db.SaveChangesAsync(ct);
            return false;
        }

        var data = await DownloadAsync(url, null, ct);
        var (title, entries) = FeedParser.Parse(data!.Content, url);
        var feed = new NewsFeed { Title = string.IsNullOrEmpty(title) ? new Uri(url).Host : title, Url = url, IsEnabled = true, IsCustom = true };
        db.NewsFeeds.Add(feed);
        await StoreAsync(db, feed, entries, data.ETag, ct);
        return true;
    }

    public async Task EnableAsync(long id, bool enabled, CancellationToken ct = default)
    {
        await using var db = database.OpenUser();
        await db.NewsFeeds.Where(f => f.Id == id).ExecuteUpdateAsync(s => s.SetProperty(f => f.IsEnabled, enabled), ct);
    }

    public async Task RemoveAsync(long id, CancellationToken ct = default)
    {
        await using var db = database.OpenUser();
        await db.NewsFeeds.Where(f => f.Id == id).ExecuteDeleteAsync(ct);
    }

    /// <summary>Refreshes the feeds not read for <paramref name="maxAge"/>. One that fails keeps its previous headlines.</summary>
    public async Task RefreshAsync(TimeSpan maxAge, CancellationToken ct = default)
    {
        await using var turn = FileLock.TryTake(database.Paths.NewsLock);
        if (turn is null) return;
        var now = clock.GetUtcNow().UtcDateTime;
        var due = (await GetFeedsAsync(ct)).Where(f => f.IsEnabled && (f.LastAttemptAt is not { } last || now - last >= maxAge)).ToList();
        var downloads = due.Select(async f =>
        {
            try
            {
                var data = await DownloadAsync(f.Url, f.ETag, ct);
                return (Feed: f, Data: data, Entries: data is null ? null : FeedParser.Parse(data.Content, f.Url).Entries, Error: SyncErrorKind.None);
            }
            catch (Exception e) when (!ct.IsCancellationRequested) { return (Feed: f, Data: null, Entries: null, Error: SyncService.Classify(e)); }
        }).ToList();

        await using var db = database.OpenUser();
        foreach (var (f, data, entries, error) in await Task.WhenAll(downloads))
        {
            // The user may have removed it meanwhile.
            if (await db.NewsFeeds.FindAsync([f.Id], ct) is not { } feed) continue;
            feed.LastAttemptAt = now;
            feed.LastError = error;
            if (entries is not null) await StoreAsync(db, feed, entries, data!.ETag, ct);
            else await db.SaveChangesAsync(ct);
        }
    }

    /// <summary>As often as the rest of the data; never by itself when the user chose to synchronize by hand.</summary>
    public async Task RefreshIfDueAsync(CancellationToken ct = default)
    {
        var hours = (await Preferences.LoadAsync(settings, ct)).SyncHours;
        if (hours > 0) await RefreshAsync(TimeSpan.FromHours(hours), ct);
    }

    /// <summary>Headlines are not worth a long wait: a server that stops halfway must not hold back the others.</summary>
    private async Task<FetchResult?> DownloadAsync(string url, string? etag, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(limit ?? TimeSpan.FromSeconds(30));
        return await http.GetAsync(url, MaxBytes, etag, timeout.Token);
    }

    private async Task StoreAsync(UserContext db, NewsFeed feed, IReadOnlyList<FeedEntry> entries, string? etag, CancellationToken ct)
    {
        var now = clock.GetUtcNow().UtcDateTime;
        (feed.LastAttemptAt, feed.LastSuccessAt, feed.ETag) = (now, now, etag);
        var latest = entries.OrderByDescending(e => e.PublishedAt ?? now).Take(MaxPerFeed).ToList();
        var known = await db.NewsItems.Where(i => i.FeedId == feed.Id).ToDictionaryAsync(i => i.Url, ct);
        foreach (var e in latest)
        {
            // A wrong date in the future would keep the headline on top forever.
            var date = e.PublishedAt > now ? now : e.PublishedAt;
            if (known.Remove(e.Url, out var item)) (item.Title, item.PublishedAt) = (e.Title, e.PublishedAt > now ? item.PublishedAt : e.PublishedAt);
            else db.NewsItems.Add(new NewsItem { Feed = feed, Title = e.Title, Url = e.Url, PublishedAt = date, FoundAt = now });
        }

        db.NewsItems.RemoveRange(known.Values);
        await db.SaveChangesAsync(ct);
    }
}
