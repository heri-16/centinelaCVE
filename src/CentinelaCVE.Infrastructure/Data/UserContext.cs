using CentinelaCVE.Core;
using CentinelaCVE.Core.Verdicts;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace CentinelaCVE.Infrastructure.Data;

public sealed class Setting
{
    public string Key { get; set; } = "";
    public string Value { get; set; } = "";
}

public sealed class Company
{
    public long Id { get; set; }
    public string Name { get; set; } = "";
}

public enum AssetOrigin { Manual = 0, Scan = 1, Csv = 2, Sbom = 3 }

/// <summary>A computer, server or application in the inventory.</summary>
public sealed class Asset
{
    public long Id { get; set; }
    public long? CompanyId { get; set; }
    public Company? Company { get; set; }
    public string Name { get; set; } = "";
    /// <summary>System name as shown to the user; <see cref="PlatformId"/> is what the engine uses.</summary>
    public string System { get; set; } = "";
    public string PlatformId { get; set; } = "";
    public AssetOrigin Origin { get; set; }
    public DateTime? ScannedAt { get; set; }
    public DateTime? EvaluatedAt { get; set; }
    /// <summary>Whether a complete review exists, against which "new" can be told.</summary>
    public bool HasBaseline { get; set; }
    public List<Component> Components { get; } = [];
    public List<InventoryFinding> Findings { get; } = [];
}

public sealed class Component
{
    public long Id { get; set; }
    public long AssetId { get; set; }
    public string Name { get; set; } = "";
    public string? Version { get; set; }
    public string PlatformId { get; set; } = "";
    public string? SourceName { get; set; }
    public string? SourceVersion { get; set; }
    public string? Architecture { get; set; }
    public Verdict Verdict { get; set; }
    public Reason Reason { get; set; }
    public int VulnerableCount { get; set; }
}

/// <summary>
/// A flaw that affects a computer. Priority data is a copy taken when evaluating, because the catalog is another file
/// and may be rebuilt; every sync refreshes it.
/// </summary>
public sealed class InventoryFinding
{
    public long Id { get; set; }
    public long AssetId { get; set; }
    public string Package { get; set; } = "";
    public string? Version { get; set; }
    public string Name { get; set; } = "";
    public long? CveKey { get; set; }
    public string? Title { get; set; }
    public Reason Reason { get; set; }
    public string? FixedVersion { get; set; }
    public string? Pocket { get; set; }
    public string? Source { get; set; }
    public DateTime? DataDate { get; set; }
    public Severity Severity { get; set; }
    public double? Score { get; set; }
    public double? Epss { get; set; }
    public bool IsKev { get; set; }
}

/// <summary>Flaws already seen in a computer, with the highest rank they reached.</summary>
public sealed class KnownFinding
{
    public long AssetId { get; set; }
    public string Package { get; set; } = "";
    public string Name { get; set; } = "";
    public int Rank { get; set; }
}

public sealed class NewsFeed
{
    public long Id { get; set; }
    public string Title { get; set; } = "";
    public string Url { get; set; } = "";
    public bool IsEnabled { get; set; }
    /// <summary>Added by the user, who can also remove it.</summary>
    public bool IsCustom { get; set; }
    public string? ETag { get; set; }
    public DateTime? LastAttemptAt { get; set; }
    public DateTime? LastSuccessAt { get; set; }
    public SyncErrorKind LastError { get; set; }
}

public sealed class NewsItem
{
    public long Id { get; set; }
    public long FeedId { get; set; }
    public NewsFeed? Feed { get; set; }
    public string Title { get; set; } = "";
    public string Url { get; set; } = "";
    public DateTime? PublishedAt { get; set; }
    public DateTime FoundAt { get; set; }
}

public enum AlertKind { Vulnerability = 0, Source = 1 }

public sealed class Alert
{
    public long Id { get; set; }
    public AlertKind Kind { get; set; }
    /// <summary>CVE or advisory, or the identifier of the source that fails.</summary>
    public string Name { get; set; } = "";
    public long? CveKey { get; set; }
    /// <summary>Not a foreign key: the history stays when a computer is deleted from the inventory.</summary>
    public long? AssetId { get; set; }
    public string? AssetName { get; set; }
    public string? Package { get; set; }
    public Severity Severity { get; set; }
    public bool IsKev { get; set; }
    public string? FixedVersion { get; set; }
    public DateTime? DataDate { get; set; }
    public DateTime CreatedAt { get; set; }
    public DateTime? ReadAt { get; set; }
    public List<AlertDelivery> Deliveries { get; } = [];
}

public enum AlertChannel { Desktop = 0, Telegram = 1, Mail = 2 }

public enum DeliveryErrorKind { None = 0, Network = 1, Credentials = 2, Rejected = 3, RateLimited = 4, NotConfigured = 5, Keyring = 6, Encryption = 7, Unavailable = 8 }

public sealed class AlertDelivery
{
    public long Id { get; set; }
    public long AlertId { get; set; }
    public Alert? Alert { get; set; }
    public AlertChannel Channel { get; set; }
    public DateTime? DeliveredAt { get; set; }
    public int Attempts { get; set; }
    public DateTime? NextAttemptAt { get; set; }
    public DeliveryErrorKind LastError { get; set; }
}

/// <summary>Private data that stays on this computer. Secrets never go here.</summary>
public sealed class UserContext(DbContextOptions<UserContext> options) : DbContext(options)
{
    public DbSet<Setting> Settings => Set<Setting>();

    public DbSet<Company> Companies => Set<Company>();
    public DbSet<Asset> Assets => Set<Asset>();
    public DbSet<Component> Components => Set<Component>();
    public DbSet<KnownFinding> KnownFindings => Set<KnownFinding>();
    public DbSet<NewsFeed> NewsFeeds => Set<NewsFeed>();
    public DbSet<NewsItem> NewsItems => Set<NewsItem>();
    public DbSet<Alert> Alerts => Set<Alert>();
    public DbSet<AlertDelivery> AlertDeliveries => Set<AlertDelivery>();
    public DbSet<InventoryFinding> Findings => Set<InventoryFinding>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        b.Entity<Setting>(e => { e.ToTable("Setting"); e.HasKey(x => x.Key); });
        b.Entity<Company>(e => { e.ToTable("Company"); e.HasIndex(x => x.Name).IsUnique(); });
        b.Entity<Asset>(e =>
        {
            e.ToTable("Asset");
            e.HasOne(x => x.Company).WithMany().HasForeignKey(x => x.CompanyId).OnDelete(DeleteBehavior.SetNull);
            e.HasMany(x => x.Components).WithOne().HasForeignKey(x => x.AssetId).OnDelete(DeleteBehavior.Cascade);
            e.HasMany(x => x.Findings).WithOne().HasForeignKey(x => x.AssetId).OnDelete(DeleteBehavior.Cascade);
        });
        b.Entity<KnownFinding>(e =>
        {
            e.ToTable("KnownFinding");
            e.HasKey(x => new { x.AssetId, x.Package, x.Name });
            e.HasOne<Asset>().WithMany().HasForeignKey(x => x.AssetId).OnDelete(DeleteBehavior.Cascade);
        });
        b.Entity<NewsFeed>(e => { e.ToTable("NewsFeed"); e.HasIndex(x => x.Url).IsUnique(); });
        b.Entity<NewsItem>(e =>
        {
            e.ToTable("NewsItem");
            e.HasIndex(x => new { x.FeedId, x.Url }).IsUnique();
            e.HasOne(x => x.Feed).WithMany().HasForeignKey(x => x.FeedId).OnDelete(DeleteBehavior.Cascade);
        });
        b.Entity<Alert>(e =>
        {
            e.ToTable("Alert");
            e.HasIndex(x => x.CreatedAt);
            e.HasMany(x => x.Deliveries).WithOne(x => x.Alert).HasForeignKey(x => x.AlertId).OnDelete(DeleteBehavior.Cascade);
        });
        b.Entity<AlertDelivery>(e => { e.ToTable("AlertDelivery"); e.HasIndex(x => new { x.Channel, x.DeliveredAt }); });
        b.Entity<Component>().ToTable("Component");
        b.Entity<InventoryFinding>().ToTable("Finding");
    }
}

public sealed class UserContextFactory : IDesignTimeDbContextFactory<UserContext>
{
    public UserContext CreateDbContext(string[] args) =>
        new(new DbContextOptionsBuilder<UserContext>().UseSqlite("Data Source=design.db").Options);
}
