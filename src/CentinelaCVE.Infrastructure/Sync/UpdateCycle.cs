using CentinelaCVE.Infrastructure.Alerts;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Inventory;
using CentinelaCVE.Infrastructure.News;
using CentinelaCVE.Infrastructure.Settings;
using CentinelaCVE.Infrastructure.Sources;
using Microsoft.EntityFrameworkCore;

namespace CentinelaCVE.Infrastructure.Sync;

/// <summary>Download, look at this computer again, compare, and tell what is new. The window and the agent run the same steps.</summary>
public sealed class UpdateCycle(Database database, SyncService sync, PlatformSources platforms, LocalScanner scanner, InventoryStore inventory,
    DeliveryService delivery, NewsService news, SettingsStore settings, TimeProvider clock)
{
    /// <summary>After a failure it tries again sooner than the usual period.</summary>
    private static readonly TimeSpan Retry = TimeSpan.FromHours(1);

    public async Task<SyncOutcome> RunAsync(IProgress<SyncProgress>? progress = null, Action? evaluating = null, CancellationToken ct = default)
    {
        var outcome = await sync.RunAsync(await platforms.CreateAsync(ct), progress, ct);
        if (outcome == SyncOutcome.AlreadyRunning) return outcome;
        evaluating?.Invoke();
        await RescanAsync(ct);
        await inventory.EvaluateAsync(announce: true, ct: ct);
        await CheckSourcesAsync(ct);
        await delivery.SendPendingAsync(ct);
        await news.RefreshAsync(TimeSpan.FromMinutes(30), ct);
        return outcome;
    }

    /// <summary>
    /// Whether the period chosen by the user has passed. The first download is large and is always started by hand.
    /// </summary>
    public async Task<bool> IsDueAsync(CancellationToken ct = default)
    {
        var hours = (await Preferences.LoadAsync(settings, ct)).SyncHours;
        if (hours == 0) return false;
        await using var db = database.OpenCatalog();
        var state = await db.Sources.AsNoTracking().FirstOrDefaultAsync(s => s.Source == SourceIds.CveList, ct);
        if (state is not { LastSuccessAt: not null, LastAttemptAt: { } last }) return false;
        var period = state.LastError == SyncErrorKind.None ? TimeSpan.FromHours(hours) : TimeSpan.FromHours(Math.Min(hours, Retry.TotalHours));
        return clock.GetUtcNow().UtcDateTime - last >= period;
    }

    /// <summary>Only if the user scanned this computer before. Otherwise installed updates would keep appearing as pending.</summary>
    private async Task RescanAsync(CancellationToken ct)
    {
        if (!(await inventory.GetAssetsAsync(ct)).Any(a => a.Origin == AssetOrigin.Scan)) return;
        try
        {
            var scan = await scanner.ScanAsync(null, ct);
            await inventory.SaveAsync(new ImportedAsset(null, scan.Host, scan.System, scan.Platform, scan.Packages), AssetOrigin.Scan, ct);
        }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            // The previous list is still valid; the next cycle tries again.
        }
    }

    private async Task CheckSourcesAsync(CancellationToken ct)
    {
        await using var catalog = database.OpenCatalog();
        var states = await catalog.Sources.AsNoTracking().ToListAsync(ct);
        await using var db = database.OpenUser();
        await AlertRules.CheckSourcesAsync(db, states, await platforms.GetIdsAsync(ct), await Preferences.LoadAsync(settings, ct), clock.GetUtcNow().UtcDateTime, ct);
        await db.SaveChangesAsync(ct);
    }
}
