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

    public async Task<IReadOnlyDictionary<string, string>> GetAllAsync(CancellationToken ct = default)
    {
        await using var db = database.OpenUser();
        return await db.Settings.AsNoTracking().ToDictionaryAsync(s => s.Key, s => s.Value, ct);
    }

    public async Task SetAllAsync(IReadOnlyDictionary<string, string> values, CancellationToken ct = default)
    {
        await using var db = database.OpenUser();
        var existing = await db.Settings.ToDictionaryAsync(s => s.Key, ct);
        foreach (var (key, value) in values)
        {
            if (existing.TryGetValue(key, out var setting)) setting.Value = value;
            else db.Settings.Add(new Setting { Key = key, Value = value });
        }

        await db.SaveChangesAsync(ct);
    }

    public async Task SetAsync(string key, string value, CancellationToken ct = default)
    {
        await using var db = database.OpenUser();
        if (await db.Settings.FindAsync([key], ct) is { } setting) setting.Value = value;
        else db.Settings.Add(new Setting { Key = key, Value = value });
        await db.SaveChangesAsync(ct);
    }
}
