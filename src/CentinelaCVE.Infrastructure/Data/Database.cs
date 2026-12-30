using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CentinelaCVE.Infrastructure.Data;

/// <summary>Opens both databases. WAL lets the interface read while a sync writes.</summary>
public sealed class Database(AppPaths paths)
{
    public AppPaths Paths => paths;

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
        // The window and the agent can start at the same time.
        await using var turn = await FileLock.WaitAsync(paths.SetupLock, ct);
        await using var catalog = OpenCatalog();
        await MigrateAsync(catalog, ct);
        await catalog.Database.ExecuteSqlRawAsync("PRAGMA journal_mode=WAL;", ct);
        await using var user = OpenUser();
        await MigrateAsync(user, ct);
    }

    private static async Task MigrateAsync(DbContext db, CancellationToken ct)
    {
        if (!(await db.Database.GetPendingMigrationsAsync(ct)).Any()) return;
        // EF leaves its own lock behind if a process dies while migrating, and would wait for it forever.
        if (await db.Database.SqlQuery<int>($"SELECT COUNT(*) AS Value FROM sqlite_master WHERE name = '__EFMigrationsLock'").SingleAsync(ct) > 0)
            await db.Database.ExecuteSqlAsync($"DELETE FROM __EFMigrationsLock", ct);
        await db.Database.MigrateAsync(ct);
    }
}
