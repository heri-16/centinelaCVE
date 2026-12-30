using CentinelaCVE.Core.Verdicts;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Settings;
using CentinelaCVE.Infrastructure.Sources;
using Microsoft.EntityFrameworkCore;

namespace CentinelaCVE.Infrastructure.Alerts;

/// <summary>Decides what is new. Each flaw of each computer is announced once, and again only if it becomes exploited.</summary>
public static class AlertRules
{
    /// <summary>A source that fails for a short time recovers alone; after this the user should know the data is old.</summary>
    public static readonly TimeSpan StaleAfter = TimeSpan.FromDays(2);

    /// <param name="announce">False when the user is looking at the result, such as after a manual scan.</param>
    public static async Task ApplyAsync(UserContext db, Asset asset, IReadOnlyCollection<InventoryFinding> findings, bool isComplete,
        Preferences preferences, bool announce, DateTime now, CancellationToken ct)
    {
        var known = await db.KnownFindings.Where(k => k.AssetId == asset.Id).ToDictionaryAsync(k => (k.Package, k.Name), ct);
        // The first complete review is the starting point. Announcing hundreds of old flaws would only teach to ignore alerts.
        var speak = announce && asset.HasBaseline;
        foreach (var f in findings.GroupBy(f => (f.Package, f.Name)).Select(g => g.First()))
        {
            var rank = Preferences.Rank(f.IsKev, f.Severity);
            var previous = -1;
            if (known.Remove((f.Package, f.Name), out var row))
            {
                previous = row.Rank;
                if (rank > row.Rank) row.Rank = rank;
            }
            else
            {
                db.KnownFindings.Add(new KnownFinding { AssetId = asset.Id, Package = f.Package, Name = f.Name, Rank = rank });
            }

            if (!speak || rank <= previous || rank < (int)preferences.Level) continue;
            // Raising from high to critical when both were already announced adds nothing.
            if (previous >= (int)preferences.Level && !f.IsKev) continue;
            Add(db, new Alert
            {
                Kind = AlertKind.Vulnerability, Name = f.Name, CveKey = f.CveKey, AssetId = asset.Id, AssetName = asset.Name, Package = f.Package,
                Severity = f.Severity, IsKev = f.IsKev, FixedVersion = f.FixedVersion, CreatedAt = now,
            }, preferences);
        }

        if (!isComplete) return;
        // Solved flaws are forgotten, so they are announced if they return. With data missing, absence means nothing.
        db.KnownFindings.RemoveRange(known.Values);
        asset.HasBaseline = true;
    }

    public static async Task CheckSourcesAsync(UserContext db, IEnumerable<SourceState> states, IReadOnlyCollection<string> inUse, Preferences preferences, DateTime now, CancellationToken ct)
    {
        foreach (var s in states.Where(s => inUse.Contains(s.Source) && s is { LastError: not SyncErrorKind.None, LastSuccessAt: not null } && now - s.LastSuccessAt > StaleAfter))
        {
            // One alert per outage.
            if (await db.Alerts.AnyAsync(a => a.Kind == AlertKind.Source && a.Name == s.Source && a.CreatedAt > s.LastSuccessAt, ct)) continue;
            Add(db, new Alert { Kind = AlertKind.Source, Name = s.Source, DataDate = s.DataDate ?? s.LastSuccessAt, CreatedAt = now }, preferences);
        }
    }

    private static void Add(UserContext db, Alert alert, Preferences p)
    {
        if (p.Desktop) alert.Deliveries.Add(new AlertDelivery { Channel = AlertChannel.Desktop });
        // A data source that fails is seen on the computer; it is not worth a message elsewhere.
        if (alert.Kind == AlertKind.Vulnerability)
        {
            if (p.Telegram.Enabled) alert.Deliveries.Add(new AlertDelivery { Channel = AlertChannel.Telegram });
            if (p.Mail.Enabled) alert.Deliveries.Add(new AlertDelivery { Channel = AlertChannel.Mail });
        }

        db.Alerts.Add(alert);
    }
}

/// <summary>Proper names, the same in every language.</summary>
public static class SourceNames
{
    public static string Get(string id) => id.Split(':', 2) switch
    {
        ["cvelist"] => "CVE List V5",
        ["kev"] => "CISA KEV",
        ["epss"] => "EPSS",
        ["exploitdb"] => "Exploit-DB",
        ["ubuntu", var release] => Platform.All.FirstOrDefault(p => p.Kind == PlatformKind.Ubuntu && p.Release == release)?.Name ?? "Ubuntu",
        ["debian" or "debian-packages", ..] => "Debian",
        ["osv", var database] => database,
        _ => id,
    };
}
