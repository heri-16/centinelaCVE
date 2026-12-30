using CentinelaCVE.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace CentinelaCVE.Infrastructure.Settings;

public sealed class SettingsStore(Database database)
{
    public async Task<string?> GetAsync(string key, CancellationToken ct = default)
    {
        await using var db = database.OpenUser();
        return (await db.Settings.AsNoTracking().FirstOrDefaultAsync(s => s.Key == key, ct))?.Value;
    }

    public async Task SetAsync(string key, string value, CancellationToken ct = default)
    {
        await using var db = database.OpenUser();
        if (await db.Settings.FindAsync([key], ct) is { } setting) setting.Value = value;
        else db.Settings.Add(new Setting { Key = key, Value = value });
        await db.SaveChangesAsync(ct);
    }
}
