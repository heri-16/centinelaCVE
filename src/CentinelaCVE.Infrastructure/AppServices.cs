using CentinelaCVE.Core.Verdicts;
using CentinelaCVE.Infrastructure.Agent;
using CentinelaCVE.Infrastructure.Alerts;
using CentinelaCVE.Infrastructure.Assistant;
using CentinelaCVE.Infrastructure.News;
using CentinelaCVE.Infrastructure.Checks;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Inventory;
using CentinelaCVE.Infrastructure.Queries;
using CentinelaCVE.Infrastructure.Secrets;
using CentinelaCVE.Infrastructure.Settings;
using CentinelaCVE.Infrastructure.Sources;
using CentinelaCVE.Infrastructure.Sync;

namespace CentinelaCVE.Infrastructure;

/// <summary>Builds the object graph once at startup, for the window and for the agent.</summary>
public sealed class AppServices
{
    public AppServices(AppPaths paths, HttpClient? client = null, LocalScanner? scanner = null,
        ISecretStore? secrets = null, IReadOnlyList<IAlertChannel>? channels = null, IBackgroundAgent? agent = null, bool canPrompt = true)
    {
        // A local model can need minutes to answer; each request to a model sets its own limit.
        var patient = client ?? HttpFetcher.CreateClient();
        if (client is null) patient.Timeout = Timeout.InfiniteTimeSpan;
        Paths = paths;
        Database = new Database(paths);
        Queries = new CatalogQueries(Database);
        Settings = new SettingsStore(Database);
        var http = new HttpFetcher(client ??= HttpFetcher.CreateClient());
        Platforms = new PlatformSources(http, paths, Settings, TimeProvider.System);
        Checker = new VulnerabilityChecker(Database);
        Online = new OnlineLookup(http, Database, TimeProvider.System);
        Inventory = new InventoryStore(Database, Checker, Platforms, Settings, TimeProvider.System);
        Scanner = scanner ?? new LocalScanner();
        Sync = new SyncService(Database, paths, TimeProvider.System);
        Secrets = secrets ?? ISecretStore.ForThisSystem(canPrompt);
        Nvd = new NvdLookup(http, Database, Secrets, TimeProvider.System);
        Alerts = new AlertStore(Database, TimeProvider.System);
        Telegram = new TelegramChannel(client, Secrets);
        Delivery = new DeliveryService(Database, Settings, channels ?? [OperatingSystem.IsWindows() ? new WindowsDesktopChannel() : new DesktopChannel(), Telegram, new MailChannel(Secrets)], TimeProvider.System);
        News = new NewsService(Database, http, Settings, TimeProvider.System);
        Assistant = new AssistantService(Settings, Secrets, patient);
        Cycle = new UpdateCycle(Database, Sync, Platforms, Scanner, Inventory, Delivery, News, Settings, TimeProvider.System);
        Agent = agent ?? CreateAgent(paths);
    }

    public static IBackgroundAgent CreateAgent(AppPaths paths) => OperatingSystem.IsWindows() ? new WindowsTaskInstaller(paths.Root) : new AgentInstaller();

    /// <summary>Downloads the data of some platforms, keeps them in later syncs and applies them to the inventory.</summary>
    public async Task<SyncOutcome> DownloadAsync(IReadOnlyList<Platform> platforms, IProgress<SyncProgress>? progress, CancellationToken ct)
    {
        foreach (var p in platforms) await Platforms.EnableAsync(p, ct);
        var outcome = await Sync.RunAsync(Platforms.CreateFor(platforms), progress, ct);
        if (outcome != SyncOutcome.AlreadyRunning) await Inventory.EvaluateAsync(announce: true, ct: ct);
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
    public ISecretStore Secrets { get; }
    public NvdLookup Nvd { get; }
    public AlertStore Alerts { get; }
    public TelegramChannel Telegram { get; }
    public DeliveryService Delivery { get; }
    public NewsService News { get; }
    public AssistantService Assistant { get; }
    public UpdateCycle Cycle { get; }
    public IBackgroundAgent Agent { get; }
}
