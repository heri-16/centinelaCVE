using CentinelaCVE.Infrastructure;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Queries;
using CentinelaCVE.Infrastructure.Settings;
using CentinelaCVE.Infrastructure.Sources;
using CentinelaCVE.Infrastructure.Sync;

namespace CentinelaCVE.Desktop;

/// <summary>Builds the object graph once at startup.</summary>
public sealed class AppServices
{
    public AppServices(AppPaths paths, HttpClient? client = null)
    {
        Paths = paths;
        Database = new Database(paths);
        Queries = new CatalogQueries(Database);
        Settings = new SettingsStore(Database);
        var http = new HttpFetcher(client ?? HttpFetcher.CreateClient());
        // Small feeds first: they finish in seconds, the first CVE List import takes minutes.
        Sync = new SyncService(Database, paths,
            [new KevSource(http), new EpssSource(http), new ExploitDbSource(http), new CveListSource(http, paths, TimeProvider.System)], TimeProvider.System);
    }

    public AppPaths Paths { get; }
    public Database Database { get; }
    public CatalogQueries Queries { get; }
    public SettingsStore Settings { get; }
    public SyncService Sync { get; }
}
