using CentinelaCVE.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace CentinelaCVE.Infrastructure.Alerts;

public sealed class AlertStore(Database database, TimeProvider clock)
{
    public async Task<IReadOnlyList<Alert>> GetAsync(bool onlyUnread, int limit, CancellationToken ct = default)
    {
        await using var db = database.OpenUser();
        return await db.Alerts.AsNoTracking().Include(a => a.Deliveries).Where(a => !onlyUnread || a.ReadAt == null)
            .OrderByDescending(a => a.CreatedAt).ThenByDescending(a => a.IsKev).ThenByDescending(a => a.Severity).ThenBy(a => a.Id).Take(limit).ToListAsync(ct);
    }

    public async Task<int> CountUnreadAsync(CancellationToken ct = default)
    {
        await using var db = database.OpenUser();
        return await db.Alerts.CountAsync(a => a.ReadAt == null, ct);
    }

    /// <param name="id">Null marks all of them.</param>
    public async Task MarkReadAsync(long? id, CancellationToken ct = default)
    {
        await using var db = database.OpenUser();
        var now = clock.GetUtcNow().UtcDateTime;
        await db.Alerts.Where(a => a.ReadAt == null && (id == null || a.Id == id)).ExecuteUpdateAsync(s => s.SetProperty(a => a.ReadAt, now), ct);
    }
}
