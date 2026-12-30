using CentinelaCVE.Core.Verdicts;
using CentinelaCVE.Infrastructure;
using CentinelaCVE.Infrastructure.Checks;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Inventory;
using CentinelaCVE.Infrastructure.Queries;
using CentinelaCVE.Infrastructure.Settings;
using CentinelaCVE.Infrastructure.Sources;
using CentinelaCVE.Infrastructure.Sync;

namespace CentinelaCVE.Desktop;

/// <summary>Builds the object graph once at startup.</summary>
public sealed class AppServices
{
    public AppServices(AppPaths paths, HttpClient? client = null, LocalScanner? scanner = null)
    {
        Paths = paths;
        Database = new Database(paths);
        Queries = new CatalogQueries(Database);
        Settings = new SettingsStore(Database);
        var http = new HttpFetcher(client ?? HttpFetcher.CreateClient());
        Platforms = new PlatformSources(http, paths, Settings, TimeProvider.System);
        Checker = new VulnerabilityChecker(Database);
        Online = new OnlineLookup(http, Database, TimeProvider.System);
        Inventory = new InventoryStore(Database, Checker, Platforms, TimeProvider.System);
        Scanner = scanner ?? new LocalScanner();
        Sync = new SyncService(Database, paths, TimeProvider.System);
    }

    /// <summary>Downloads the data of some platforms, keeps them in later syncs and applies them to the inventory.</summary>
    public async Task<SyncOutcome> DownloadAsync(IReadOnlyList<Platform> platforms, IProgress<SyncProgress>? progress, CancellationToken ct)
    {
        foreach (var p in platforms) await Platforms.EnableAsync(p, ct);
        var outcome = await Sync.RunAsync(Platforms.CreateFor(platforms), progress, ct);
        if (outcome != SyncOutcome.AlreadyRunning) await Inventory.EvaluateAsync(ct: ct);
        return outcome;
    }

    public AppPaths Paths { get; }
    public Database Database { get; }
    public CatalogQueries Queries { get; }
    public SettingsStore Settings { get; }
    public PlatformSources Platforms { get; }
    public VulnerabilityChecker Checker { get; }
    public OnlineLookup Online { get; }
    public InventoryStore Inventory { get; }
    public LocalScanner Scanner { get; }
    public SyncService Sync { get; }
}
