using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace CentinelaCVE.Infrastructure.Data;

public sealed class Setting
{
    public string Key { get; set; } = "";
    public string Value { get; set; } = "";
}

/// <summary>Private data that stays on this computer. Secrets never go here.</summary>
public sealed class UserContext(DbContextOptions<UserContext> options) : DbContext(options)
{
    public DbSet<Setting> Settings => Set<Setting>();

    protected override void OnModelCreating(ModelBuilder b) =>
        b.Entity<Setting>(e => { e.ToTable("Setting"); e.HasKey(x => x.Key); });
}

public sealed class UserContextFactory : IDesignTimeDbContextFactory<UserContext>
{
    public UserContext CreateDbContext(string[] args) =>
        new(new DbContextOptionsBuilder<UserContext>().UseSqlite("Data Source=design.db").Options);
}
