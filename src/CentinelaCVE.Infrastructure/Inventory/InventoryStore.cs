using CentinelaCVE.Core;
using CentinelaCVE.Core.Verdicts;
using CentinelaCVE.Infrastructure.Checks;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Alerts;
using CentinelaCVE.Infrastructure.Settings;
using CentinelaCVE.Infrastructure.Sources;
using Microsoft.EntityFrameworkCore;

namespace CentinelaCVE.Infrastructure.Inventory;

public sealed record AssetSummary(long Id, string Name, string? Company, string System, AssetOrigin Origin, DateTime? ScannedAt, DateTime? EvaluatedAt,
    int Components, int Vulnerable, int Review);

public sealed record AssetDetail(Asset Asset, IReadOnlyList<Component> Components, IReadOnlyList<InventoryFinding> Findings, IReadOnlyList<Platform> MissingPlatforms);

public sealed record PriorityItem(InventoryFinding Finding, string AssetName, int OtherAssets);

public sealed record InventorySummary(int Assets, int AffectedAssets, int CriticalCves, int KevCves, int Review, IReadOnlyList<PriorityItem> First);

/// <summary>The user's companies, computers and packages, with the verdicts of the last evaluation. Never leaves user.db.</summary>
public sealed class InventoryStore(Database database, VulnerabilityChecker checker, PlatformSources platforms, SettingsStore settings, TimeProvider clock)
{
    /// <summary>Writes take turns, also with the other process: an evaluation must not find its packages replaced halfway.</summary>
    private Task<FileStream> LockAsync(CancellationToken ct) => FileLock.WaitAsync(database.Paths.InventoryLock, ct);

    /// <summary>
    /// Insufficient data that someone should look at. A package nobody has published advisories about is counted apart:
    /// it is not proven safe, but there is nothing to review either.
    /// </summary>
    public static bool NeedsReview(Verdict verdict, Reason reason) =>
        verdict == Verdict.InsufficientData && reason is not (Reason.PackageUnknown or Reason.UnfixedNotPublished or Reason.NameMatchOnly);

    public async Task<IReadOnlyList<string>> GetCompaniesAsync(CancellationToken ct = default)
    {
        await using var db = database.OpenUser();
        return await db.Companies.OrderBy(c => c.Name).Select(c => c.Name).ToListAsync(ct);
    }

    public async Task<IReadOnlyList<AssetSummary>> GetAssetsAsync(CancellationToken ct = default)
    {
        await using var db = database.OpenUser();
        return await db.Assets.AsNoTracking().OrderBy(a => a.Name).Select(a => new AssetSummary(a.Id, a.Name, a.Company!.Name, a.System, a.Origin, a.ScannedAt, a.EvaluatedAt,
            a.Components.Count,
            a.Findings.Select(f => f.Name).Distinct().Count(),
            a.Components.Count(c => c.Verdict == Verdict.InsufficientData && c.Reason != Reason.PackageUnknown && c.Reason != Reason.UnfixedNotPublished && c.Reason != Reason.NameMatchOnly))).ToListAsync(ct);
    }

    public async Task<AssetDetail?> GetAssetAsync(long id, CancellationToken ct = default)
    {
        await using var db = database.OpenUser();
        var asset = await db.Assets.AsNoTracking().Include(a => a.Company).FirstOrDefaultAsync(a => a.Id == id, ct);
        if (asset is null) return null;
        var components = await db.Components.AsNoTracking().Where(c => c.AssetId == id).OrderBy(c => c.Name).ToListAsync(ct);
        var findings = await db.Findings.AsNoTracking().Where(f => f.AssetId == id).ToListAsync(ct);
        var missing = components.Where(c => c.Reason == Reason.PlatformDataMissing).Select(c => c.PlatformId).Distinct().Select(Platform.Find).OfType<Platform>().Where(p => p.NeedsData).ToList();
        return new(asset, components, Order(findings), missing);
    }

    private static List<InventoryFinding> Order(IEnumerable<InventoryFinding> findings) =>
        [.. findings.OrderByDescending(f => new Priority(f.IsKev, f.Epss, f.Score)).ThenBy(f => f.Name, StringComparer.Ordinal).ThenBy(f => f.Package, StringComparer.Ordinal)];

    public async Task<InventorySummary> GetSummaryAsync(CancellationToken ct = default)
    {
        await using var db = database.OpenUser();
        var assets = await db.Assets.AsNoTracking().ToDictionaryAsync(a => a.Id, a => a.Name, ct);
        var findings = await db.Findings.AsNoTracking().ToListAsync(ct);
        var review = await db.Components.CountAsync(c => c.Verdict == Verdict.InsufficientData && c.Reason != Reason.PackageUnknown && c.Reason != Reason.UnfixedNotPublished && c.Reason != Reason.NameMatchOnly, ct);
        var first = Order(findings).GroupBy(f => (f.Name, f.Package))
            .Select(g => new PriorityItem(g.First(), assets[g.First().AssetId], g.Select(f => f.AssetId).Distinct().Count() - 1)).Take(10).ToList();
        return new(assets.Count, findings.Select(f => f.AssetId).Distinct().Count(),
            findings.Where(f => f.Severity == Severity.Critical).Select(f => f.Name).Distinct().Count(),
            findings.Where(f => f.IsKev).Select(f => f.Name).Distinct().Count(), review, first);
    }

    /// <summary>Creates the computer or, if it already exists in that company, replaces its packages.</summary>
    public async Task<long> SaveAsync(ImportedAsset data, AssetOrigin origin, CancellationToken ct = default)
    {
        await using var turn = await LockAsync(ct);
        await using var db = database.OpenUser();
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        Company? company = null;
        if (data.Company is { Length: > 0 } name)
        {
            company = await db.Companies.FirstOrDefaultAsync(c => c.Name == name, ct);
            if (company is null) db.Companies.Add(company = new Company { Name = name });
        }

        // The scan of this computer is always the same entry, even if the user renamed it or gave it a company.
        var asset = origin == AssetOrigin.Scan
            ? await db.Assets.FirstOrDefaultAsync(a => a.Origin == AssetOrigin.Scan, ct)
            : await db.Assets.FirstOrDefaultAsync(a => a.Origin != AssetOrigin.Scan && a.Name == data.Name && (company == null ? a.CompanyId == null : a.Company == company), ct);
        if (asset is null) db.Assets.Add(asset = new Asset { Name = data.Name, Company = company });
        asset.System = data.System;
        asset.PlatformId = data.Platform.Id;
        asset.Origin = origin;
        asset.ScannedAt = clock.GetUtcNow().UtcDateTime;
        asset.EvaluatedAt = null;
        await db.SaveChangesAsync(ct);
        await db.Components.Where(c => c.AssetId == asset.Id).ExecuteDeleteAsync(ct);
        await db.Findings.Where(f => f.AssetId == asset.Id).ExecuteDeleteAsync(ct);
        db.ChangeTracker.AutoDetectChangesEnabled = false;
        db.Components.AddRange(data.Packages.Distinct().Select(p => New(asset.Id, p)));
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);

        // Later syncs bring the advisories of what is installed.
        foreach (var platform in data.Packages.Select(p => p.Platform).Distinct()) await platforms.EnableAsync(platform, ct);
        return asset.Id;
    }

    private static Component New(long assetId, PackageInfo p) => new()
    {
        AssetId = assetId, Name = p.Name, Version = p.Version, PlatformId = p.Platform.Id, SourceName = p.SourceName, SourceVersion = p.SourceVersion, Architecture = p.Architecture,
    };

    public async Task AddComponentAsync(long assetId, PackageInfo package, CancellationToken ct = default)
    {
        await using var turn = await LockAsync(ct);
        await using (var db = database.OpenUser())
        {
            db.Components.Add(New(assetId, package));
            await db.SaveChangesAsync(ct);
        }

        await platforms.EnableAsync(package.Platform, ct);
    }

    public async Task RemoveComponentAsync(long id, CancellationToken ct = default)
    {
        await using var turn = await LockAsync(ct);
        await using var db = database.OpenUser();
        await db.Components.Where(c => c.Id == id).ExecuteDeleteAsync(ct);
    }

    public async Task RenameAssetAsync(long id, string name, string? company, CancellationToken ct = default)
    {
        await using var turn = await LockAsync(ct);
        await using var db = database.OpenUser();
        var asset = await db.Assets.FirstAsync(a => a.Id == id, ct);
        asset.Name = name;
        asset.CompanyId = null;
        if (company is { Length: > 0 })
        {
            asset.Company = await db.Companies.FirstOrDefaultAsync(c => c.Name == company, ct);
            if (asset.Company is null) db.Companies.Add(asset.Company = new Company { Name = company });
        }

        await db.SaveChangesAsync(ct);
        await db.Companies.Where(c => !db.Assets.Any(a => a.CompanyId == c.Id)).ExecuteDeleteAsync(ct);
    }

    public async Task DeleteAssetAsync(long id, CancellationToken ct = default)
    {
        await using var turn = await LockAsync(ct);
        await using var db = database.OpenUser();
        await db.Assets.Where(a => a.Id == id).ExecuteDeleteAsync(ct);
        await db.Companies.Where(c => !db.Assets.Any(a => a.CompanyId == c.Id)).ExecuteDeleteAsync(ct);
    }

    /// <summary>Applies the current catalog to one computer, or to all of them.</summary>
    /// <param name="announce">Whether new flaws raise alerts. Not when the user is already looking at the result.</param>
    public async Task EvaluateAsync(long? assetId = null, IProgress<double>? progress = null, bool announce = false, CancellationToken ct = default)
    {
        await using var turn = await LockAsync(ct);
        await using var db = database.OpenUser();
        var preferences = await Preferences.LoadAsync(settings, ct);
        var assets = await db.Assets.Where(a => assetId == null || a.Id == assetId).ToListAsync(ct);
        for (var i = 0; i < assets.Count; i++)
        {
            var asset = assets[i];
            var index = i;
            var components = await db.Components.Where(c => c.AssetId == asset.Id).ToListAsync(ct);
            var results = await checker.CheckAllAsync(
                [.. components.Select(c => new CheckQuery(Platform.Find(c.PlatformId) ?? Platform.Unknown, c.Name, c.Version, null, c.SourceName, c.SourceVersion))],
                new Relay(p => progress?.Report((index + p) / assets.Count)), ct);

            await using var tx = await db.Database.BeginTransactionAsync(ct);
            await db.Findings.Where(f => f.AssetId == asset.Id).ExecuteDeleteAsync(ct);
            var findings = new Dictionary<(string, string, string?), InventoryFinding>();
            foreach (var (component, result) in components.Zip(results))
            {
                component.Verdict = result.Overall.Verdict;
                component.Reason = result.Overall.Reason;
                component.VulnerableCount = result.Items.Count;
                // Binaries of one source share their flaws; the list shows each flaw once.
                var package = component.SourceName ?? component.Name;
                foreach (var item in result.Items)
                {
                    findings.TryAdd((package, item.Name, component.Version), new InventoryFinding
                    {
                        AssetId = asset.Id, Package = package, Version = component.SourceVersion ?? component.Version, Name = item.Name, CveKey = item.Cve?.Key, Title = item.Title,
                        Reason = item.Finding.Reason, FixedVersion = item.Finding.FixedVersion, Pocket = item.Finding.Pocket,
                        Source = item.Finding.Source, DataDate = item.Finding.DataDate,
                        Severity = item.Severity, Score = item.Score, Epss = item.Epss, IsKev = item.IsKev,
                    });
                }
            }

            var final = findings.Values.DistinctBy(f => (f.Package, f.Name, f.Version)).ToList();
            db.Findings.AddRange(final);
            asset.EvaluatedAt = clock.GetUtcNow().UtcDateTime;
            // In the same transaction: a flaw is never remembered as seen without its alert.
            await AlertRules.ApplyAsync(db, asset, final, components.Count > 0 && components.All(c => c.Reason != Reason.PlatformDataMissing), preferences, announce, asset.EvaluatedAt.Value, ct);
            await db.SaveChangesAsync(ct);
            await tx.CommitAsync(ct);
            foreach (var entry in db.ChangeTracker.Entries().Where(e => e.Entity is not Asset).ToList()) entry.State = EntityState.Detached;
        }
    }

    private sealed class Relay(Action<double> report) : IProgress<double>
    {
        public void Report(double value) => report(value);
    }
}
