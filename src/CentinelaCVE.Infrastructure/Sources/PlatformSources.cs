using CentinelaCVE.Core.Verdicts;
using CentinelaCVE.Infrastructure.Settings;

namespace CentinelaCVE.Infrastructure.Sources;

/// <summary>Decides what to synchronize: the core sources, plus those of the platforms the user has chosen.</summary>
public sealed class PlatformSources(HttpFetcher http, AppPaths paths, SettingsStore settings, TimeProvider clock)
{
    private const string Key = "platforms";

    public static IReadOnlyList<string> IdsFor(Platform p) => p.Kind switch
    {
        PlatformKind.Ubuntu => ["ubuntu:" + p.Release],
        PlatformKind.Debian or PlatformKind.Kali => ["debian", "debian-packages:" + p.Release],
        PlatformKind.RedHat => ["osv:Red Hat"],
        PlatformKind.Library => ["osv:" + p.Release],
        _ => [],
    };

    public async Task<IReadOnlyList<Platform>> GetEnabledAsync(CancellationToken ct = default) =>
        [.. (await settings.GetAsync(Key, ct) ?? "").Split('|').Select(Platform.Find).OfType<Platform>()];

    public async Task EnableAsync(Platform platform, CancellationToken ct = default)
    {
        var enabled = await GetEnabledAsync(ct);
        if (platform.NeedsData && !enabled.Contains(platform))
            await settings.SetAsync(Key, string.Join('|', enabled.Append(platform).Select(p => p.Id)), ct);
    }

    public async Task<IReadOnlyList<string>> GetIdsAsync(CancellationToken ct = default) =>
        [.. SourceIds.Core, .. (await GetEnabledAsync(ct)).SelectMany(IdsFor).Distinct()];

    /// <summary>Small feeds first: they finish in seconds, the first CVE List import takes minutes.</summary>
    public async Task<IReadOnlyList<ISource>> CreateAsync(CancellationToken ct = default) =>
    [
        new KevSource(http), new EpssSource(http), new ExploitDbSource(http),
        .. (await GetIdsAsync(ct)).Except(SourceIds.Core).Select(Create),
        new CveListSource(http, paths, clock),
    ];

    public IReadOnlyList<ISource> CreateFor(params IEnumerable<Platform> chosen) => [.. chosen.SelectMany(IdsFor).Distinct().Select(Create)];

    private ISource Create(string id) => id.Split(':', 2) switch
    {
        ["ubuntu", var release] => new UbuntuOvalSource(http, release),
        ["debian"] => new DebianTrackerSource(http),
        ["debian-packages", var release] => new DebianPackagesSource(http, release),
        ["osv", var database] => new OsvSource(http, paths, database),
        _ => throw new ArgumentOutOfRangeException(nameof(id), id, null),
    };
}
