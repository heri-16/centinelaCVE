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

/// <summary>Private data that stays on this computer. Secrets never go here.</summary>
public sealed class UserContext(DbContextOptions<UserContext> options) : DbContext(options)
{
    public DbSet<Setting> Settings => Set<Setting>();

    public DbSet<Company> Companies => Set<Company>();
    public DbSet<Asset> Assets => Set<Asset>();
    public DbSet<Component> Components => Set<Component>();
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
        b.Entity<Component>().ToTable("Component");
        b.Entity<InventoryFinding>().ToTable("Finding");
    }
}

public sealed class UserContextFactory : IDesignTimeDbContextFactory<UserContext>
{
    public UserContext CreateDbContext(string[] args) =>
        new(new DbContextOptionsBuilder<UserContext>().UseSqlite("Data Source=design.db").Options);
}
