using System.Globalization;
using CentinelaCVE.Core;

namespace CentinelaCVE.Infrastructure.Settings;

/// <summary>From which rank a new vulnerability is worth interrupting the user.</summary>
public enum AlertLevel { High = 1, Critical = 2, Kev = 3 }

public sealed record TelegramOptions(bool Enabled, string ChatId, bool Details);
public sealed record MailOptions(bool Enabled, string Host, int Port, string User, string From, string To, bool Details);

/// <summary>User preferences. Tokens and passwords are not here: they live in the system keyring.</summary>
/// <param name="SyncHours">0 means only when the user asks.</param>
public sealed record Preferences(int SyncHours, bool Background, AlertLevel Level, bool Desktop, TelegramOptions Telegram, MailOptions Mail)
{
    public static readonly int[] SyncChoices = [0, 1, 6, 12, 24];

    public static async Task<Preferences> LoadAsync(SettingsStore store, CancellationToken ct = default)
    {
        var v = await store.GetAllAsync(ct);
        return new Preferences(
            Number("sync.hours", 6) is var h && SyncChoices.Contains(h) ? h : 6,
            Flag("background", false),
            Enum.TryParse<AlertLevel>(v.GetValueOrDefault("alert.level"), out var level) && Enum.IsDefined(level) ? level : AlertLevel.Critical,
            Flag("alert.desktop", true),
            new(Flag("telegram.enabled", false), Text("telegram.chat"), Flag("telegram.details", false)),
            new(Flag("mail.enabled", false), Text("mail.host"), Number("mail.port", 587), Text("mail.user"), Text("mail.from"), Text("mail.to"), Flag("mail.details", false)));

        string Text(string key) => v.GetValueOrDefault(key) ?? "";
        bool Flag(string key, bool fallback) => v.TryGetValue(key, out var s) ? s == "1" : fallback;
        int Number(string key, int fallback) => int.TryParse(v.GetValueOrDefault(key), NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : fallback;
    }

    public Task SaveAsync(SettingsStore store, CancellationToken ct = default)
    {
        return store.SetAllAsync(new Dictionary<string, string>
        {
            ["sync.hours"] = SyncHours.ToString(CultureInfo.InvariantCulture), ["background"] = Flag(Background),
            ["alert.level"] = Level.ToString(), ["alert.desktop"] = Flag(Desktop),
            ["telegram.enabled"] = Flag(Telegram.Enabled), ["telegram.chat"] = Telegram.ChatId, ["telegram.details"] = Flag(Telegram.Details),
            ["mail.enabled"] = Flag(Mail.Enabled), ["mail.host"] = Mail.Host, ["mail.port"] = Mail.Port.ToString(CultureInfo.InvariantCulture),
            ["mail.user"] = Mail.User, ["mail.from"] = Mail.From, ["mail.to"] = Mail.To, ["mail.details"] = Flag(Mail.Details),
        }, ct);

        static string Flag(bool value) => value ? "1" : "0";
    }

    /// <summary>KEV above everything, as in the rest of the application.</summary>
    public static int Rank(bool isKev, Severity severity) => isKev ? (int)AlertLevel.Kev : severity switch
    {
        Severity.Critical => (int)AlertLevel.Critical,
        Severity.High => (int)AlertLevel.High,
        _ => 0,
    };
}
