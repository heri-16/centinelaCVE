using CentinelaCVE.Core;
using CentinelaCVE.Core.Verdicts;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace CentinelaCVE.Infrastructure.Data;

public sealed class Cve
{
    /// <summary><see cref="CveId.Key"/>; also the rowid of the FTS index.</summary>
    public long Key { get; set; }
    public string? Title { get; set; }
    public string Description { get; set; } = "";
    public bool IsRejected { get; set; }
    public DateTime? PublishedAt { get; set; }
    public DateTime? UpdatedAt { get; set; }
    public double? BaseScore { get; set; }
    public Severity Severity { get; set; }
    public bool HasExploitReference { get; set; }
}

public sealed class CvssScore
{
    public long Id { get; set; }
    public long CveKey { get; set; }
    public string Source { get; set; } = "";
    public string Version { get; set; } = "";
    public string? Vector { get; set; }
    public double Score { get; set; }
    public Severity Severity { get; set; }
}

public sealed class AffectedRange
{
    public long Id { get; set; }
    public long CveKey { get; set; }
    public string? Vendor { get; set; }
    public string? Product { get; set; }
    public string? Package { get; set; }
    public string? VersionType { get; set; }
    public string? Introduced { get; set; }
    public string? Fixed { get; set; }
    public string? LastAffected { get; set; }
    public AffectedStatus Status { get; set; }
    public AffectedStatus DefaultStatus { get; set; }
}

public sealed class CveReference
{
    public long Id { get; set; }
    public long CveKey { get; set; }
    public string Url { get; set; } = "";
    public string Source { get; set; } = "";
    public bool IsExploit { get; set; }
}

public sealed class KevEntry
{
    public long CveKey { get; set; }
    public string Name { get; set; } = "";
    public DateOnly DateAdded { get; set; }
    public DateOnly? DueDate { get; set; }
    public string RequiredAction { get; set; } = "";
    public bool KnownRansomware { get; set; }
}

public sealed class EpssScore
{
    public long CveKey { get; set; }
    public double Score { get; set; }
    public double Percentile { get; set; }
}

public sealed class ExploitRef
{
    public long ExploitDbId { get; set; }
    public long CveKey { get; set; }
    public string Title { get; set; } = "";
    public DateOnly? PublishedAt { get; set; }
    public bool Verified { get; set; }
}

/// <summary>What a distribution says about a CVE in one of its source packages.</summary>
public sealed class DistroStatus
{
    public long Id { get; set; }
    public long CveKey { get; set; }
    /// <summary>"ubuntu", "debian" or "redhat".</summary>
    public string Distro { get; set; } = "";
    public string Release { get; set; } = "";
    public string Package { get; set; } = "";
    public StatementKind Status { get; set; }
    public string? FixedVersion { get; set; }
    public string? Pocket { get; set; }
    /// <summary>Set when the row was fetched on request for a single CVE instead of by a full sync.</summary>
    public DateTime? FetchedOnline { get; set; }
}

/// <summary>Distributions track source packages, but users know the names of the installed (binary) ones.</summary>
public sealed class DistroPackage
{
    public string Distro { get; set; } = "";
    public string Release { get; set; } = "";
    public string Binary { get; set; } = "";
    public string Source { get; set; } = "";
    /// <summary>Whether the version of the binary can be compared with the ones published for the source.</summary>
    public VersionOrigin Origin { get; set; }
}

/// <summary>An OSV record: GitHub, PyPA and other library advisories, and Red Hat errata.</summary>
public sealed class Advisory
{
    public long Id { get; set; }
    public string Name { get; set; } = "";
    /// <summary>OSV database it was downloaded from, such as "PyPI" or "Red Hat".</summary>
    public string Database { get; set; } = "";
    public string? Title { get; set; }
    public DateTime? PublishedAt { get; set; }
}

public sealed class AdvisoryCve
{
    public long AdvisoryId { get; set; }
    public long CveKey { get; set; }
}

public sealed class AdvisoryRange
{
    public long Id { get; set; }
    public long AdvisoryId { get; set; }
    public string Ecosystem { get; set; } = "";
    public string Package { get; set; } = "";
    public string? Introduced { get; set; }
    public string? Fixed { get; set; }
    public string? LastAffected { get; set; }
    public string? Pocket { get; set; }
}

/// <summary>What NVD says about a CVE, stored when the user asks for it.</summary>
public sealed class NvdRecord
{
    public long CveKey { get; set; }
    public string Status { get; set; } = "";
    public double? Score { get; set; }
    public string? Vector { get; set; }
    public string? CvssVersion { get; set; }
    public string? CvssSource { get; set; }
    /// <summary>One per line.</summary>
    public string Weaknesses { get; set; } = "";
    public string Cpes { get; set; } = "";
    public DateTime? UpdatedAt { get; set; }
    public DateTime FetchedAt { get; set; }
}

public enum SyncErrorKind { None = 0, Network, RateLimited, InvalidData, DiskSpace, Unexpected }

public sealed class SourceState
{
    public string Source { get; set; } = "";
    /// <summary>Position of the last change applied, for incremental sources.</summary>
    public string? Cursor { get; set; }
    public string? ETag { get; set; }
    /// <summary>Date the publisher gives to the data, not when it was downloaded.</summary>
    public DateTime? DataDate { get; set; }
    public DateTime? LastAttemptAt { get; set; }
    public DateTime? LastSuccessAt { get; set; }
    public SyncErrorKind LastError { get; set; }
}

public sealed class CatalogContext(DbContextOptions<CatalogContext> options) : DbContext(options)
{
    public DbSet<Cve> Cves => Set<Cve>();
    public DbSet<CvssScore> CvssScores => Set<CvssScore>();
    public DbSet<AffectedRange> AffectedRanges => Set<AffectedRange>();
    public DbSet<CveReference> References => Set<CveReference>();
    public DbSet<KevEntry> Kev => Set<KevEntry>();
    public DbSet<EpssScore> Epss => Set<EpssScore>();
    public DbSet<ExploitRef> Exploits => Set<ExploitRef>();
    public DbSet<DistroStatus> DistroStatuses => Set<DistroStatus>();
    public DbSet<DistroPackage> DistroPackages => Set<DistroPackage>();
    public DbSet<Advisory> Advisories => Set<Advisory>();
    public DbSet<AdvisoryCve> AdvisoryCves => Set<AdvisoryCve>();
    public DbSet<AdvisoryRange> AdvisoryRanges => Set<AdvisoryRange>();
    public DbSet<NvdRecord> NvdRecords => Set<NvdRecord>();
    public DbSet<SourceState> Sources => Set<SourceState>();

    // KEV, EPSS and Exploit-DB may name a CVE before the CVE List does, so there are no foreign keys to Cve.
    protected override void OnModelCreating(ModelBuilder b)
    {
        b.Entity<Cve>(e =>
        {
            e.ToTable("Cve");
            e.HasKey(x => x.Key);
            e.Property(x => x.Key).ValueGeneratedNever().HasColumnOrder(0);
            // Long text goes last: SQLite reads through it to reach later columns, which made searches take seconds.
            e.Property(x => x.Title).HasColumnOrder(10);
            e.Property(x => x.Description).HasColumnOrder(11);
            // Covers filters and sorting without touching the text.
            e.HasIndex(x => new { x.IsRejected, x.Severity, x.BaseScore, x.HasExploitReference });
        });
        b.Entity<CvssScore>(e => { e.ToTable("CvssScore"); e.HasIndex(x => x.CveKey); });
        b.Entity<AffectedRange>(e => { e.ToTable("AffectedRange"); e.HasIndex(x => x.CveKey); });
        b.Entity<CveReference>(e => { e.ToTable("Reference"); e.HasIndex(x => x.CveKey); });
        b.Entity<KevEntry>(e => { e.ToTable("KevEntry"); e.HasKey(x => x.CveKey); e.Property(x => x.CveKey).ValueGeneratedNever(); });
        b.Entity<EpssScore>(e => { e.ToTable("EpssScore"); e.HasKey(x => x.CveKey); e.Property(x => x.CveKey).ValueGeneratedNever(); });
        b.Entity<ExploitRef>(e => { e.ToTable("ExploitRef"); e.HasKey(x => new { x.CveKey, x.ExploitDbId }); });
        b.Entity<DistroStatus>(e => { e.ToTable("DistroStatus"); e.HasIndex(x => x.CveKey); e.HasIndex(x => new { x.Distro, x.Release, x.Package }); });
        b.Entity<DistroPackage>(e => { e.ToTable("DistroPackage"); e.HasKey(x => new { x.Distro, x.Release, x.Binary, x.Source }); });
        b.Entity<Advisory>(e => { e.ToTable("Advisory"); e.HasIndex(x => new { x.Database, x.Name }).IsUnique(); });
        b.Entity<AdvisoryCve>(e => { e.ToTable("AdvisoryCve"); e.HasKey(x => new { x.AdvisoryId, x.CveKey }); e.HasIndex(x => x.CveKey); });
        b.Entity<AdvisoryRange>(e => { e.ToTable("AdvisoryRange"); e.HasIndex(x => x.AdvisoryId); e.HasIndex(x => new { x.Ecosystem, x.Package }); });
        b.Entity<NvdRecord>(e => { e.ToTable("NvdRecord"); e.HasKey(x => x.CveKey); e.Property(x => x.CveKey).ValueGeneratedNever(); });
        b.Entity<SourceState>(e => { e.ToTable("SourceState"); e.HasKey(x => x.Source); });
    }
}

public sealed class CatalogContextFactory : IDesignTimeDbContextFactory<CatalogContext>
{
    public CatalogContext CreateDbContext(string[] args) =>
        new(new DbContextOptionsBuilder<CatalogContext>().UseSqlite("Data Source=design.db").Options);
}
