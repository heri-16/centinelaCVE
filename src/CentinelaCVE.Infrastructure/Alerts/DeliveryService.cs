using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Settings;
using Microsoft.EntityFrameworkCore;

namespace CentinelaCVE.Infrastructure.Alerts;

/// <summary>Sends what is pending, one message per channel, and retries later what fails.</summary>
public sealed class DeliveryService(Database database, SettingsStore settings, IEnumerable<IAlertChannel> channels, TimeProvider clock)
{
    public const int MaxAttempts = 12;

    /// <summary>5, 10, 20… minutes, up to 6 hours.</summary>
    public static TimeSpan Backoff(int attempts) => TimeSpan.FromMinutes(Math.Min(5 * Math.Pow(2, Math.Max(0, attempts - 1)), 360));

    public async Task SendPendingAsync(CancellationToken ct = default)
    {
        // If the other process is already sending, there is nothing to add.
        await using var turn = FileLock.TryTake(database.Paths.DeliveryLock);
        if (turn is null) return;
        var preferences = await Preferences.LoadAsync(settings, ct);
        foreach (var channel in channels)
        {
            var now = clock.GetUtcNow().UtcDateTime;
            await using var db = database.OpenUser();
            var due = await db.AlertDeliveries.Include(d => d.Alert).Where(d => d.Channel == channel.Channel && d.DeliveredAt == null && d.Attempts < MaxAttempts
                && (d.NextAttemptAt == null || d.NextAttemptAt <= now)).ToListAsync(ct);
            if (due.Count == 0) continue;

            var (enabled, details, lines) = channel.Channel switch
            {
                AlertChannel.Telegram => (preferences.Telegram.Enabled, preferences.Telegram.Details, 20),
                AlertChannel.Mail => (preferences.Mail.Enabled, preferences.Mail.Details, 100),
                _ => (preferences.Desktop, true, 4),
            };
            if (!enabled)
            {
                // The user switched the channel off with messages waiting: they must not go out later.
                db.AlertDeliveries.RemoveRange(due);
                await db.SaveChangesAsync(ct);
                continue;
            }

            try
            {
                await channel.SendAsync(AlertMessage.Build([.. due.Select(d => d.Alert!)], details, lines), preferences, ct);
                foreach (var d in due) (d.DeliveredAt, d.LastError) = (now, DeliveryErrorKind.None);
            }
            catch (DeliveryException e)
            {
                foreach (var d in due)
                {
                    d.Attempts++;
                    d.LastError = e.Kind;
                    d.NextAttemptAt = now + (e.RetryAfter ?? Backoff(d.Attempts));
                }
            }

            // A message that went out is always recorded, or it would be sent twice.
            await db.SaveChangesAsync(CancellationToken.None);
        }
    }

    public Task TestAsync(AlertChannel channel, Preferences preferences, CancellationToken ct = default) =>
        channels.Single(c => c.Channel == channel).SendAsync(new(Localization.Messages.Get("Alert_TestTitle"), Localization.Messages.Get("Alert_TestBody")), preferences, ct);
}
