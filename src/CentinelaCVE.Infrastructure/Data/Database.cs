using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CentinelaCVE.Infrastructure.Data;

/// <summary>Opens both databases. WAL lets the interface read while a sync writes.</summary>
public sealed class Database(AppPaths paths)
{
    private static string ConnectionString(string path) =>
        new SqliteConnectionStringBuilder { DataSource = path, DefaultTimeout = 60 }.ToString();

    public CatalogContext OpenCatalog() =>
        new(new DbContextOptionsBuilder<CatalogContext>().UseSqlite(ConnectionString(paths.Catalog)).Options);

    public UserContext OpenUser() =>
        new(new DbContextOptionsBuilder<UserContext>().UseSqlite(ConnectionString(paths.User)).Options);

    public async Task<SqliteConnection> OpenCatalogConnectionAsync(CancellationToken ct = default)
    {
        var connection = new SqliteConnection(ConnectionString(paths.Catalog));
        await connection.OpenAsync(ct);
        await using var pragma = connection.CreateCommand();
        pragma.CommandText = "PRAGMA synchronous=NORMAL; PRAGMA cache_size=-65536; PRAGMA temp_store=MEMORY;";
        await pragma.ExecuteNonQueryAsync(ct);
        return connection;
    }

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        await using var catalog = OpenCatalog();
        await catalog.Database.MigrateAsync(ct);
        await catalog.Database.ExecuteSqlRawAsync("PRAGMA journal_mode=WAL;", ct);
        await using var user = OpenUser();
        await user.Database.MigrateAsync(ct);
    }
}
