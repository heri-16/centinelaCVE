using CentinelaCVE.Infrastructure;
using CentinelaCVE.Infrastructure.Checks;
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
        Platforms = new PlatformSources(http, paths, Settings, TimeProvider.System);
        Checker = new VulnerabilityChecker(Database);
        Online = new OnlineLookup(http, Database, TimeProvider.System);
        Sync = new SyncService(Database, paths, TimeProvider.System);
    }

    public AppPaths Paths { get; }
    public Database Database { get; }
    public CatalogQueries Queries { get; }
    public SettingsStore Settings { get; }
    public PlatformSources Platforms { get; }
    public VulnerabilityChecker Checker { get; }
    public OnlineLookup Online { get; }
    public SyncService Sync { get; }
}
