using System.Net;
using System.Net.Http.Json;
using System.Security.Authentication;
using System.Text.Json;
using System.Text.RegularExpressions;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Localization;
using CentinelaCVE.Infrastructure.Secrets;
using CentinelaCVE.Infrastructure.Settings;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;
using Tmds.DBus.Protocol;

namespace CentinelaCVE.Infrastructure.Alerts;

/// <summary>Carries only a category: the original message could include a token or an address.</summary>
public sealed class DeliveryException(DeliveryErrorKind kind, TimeSpan? retryAfter = null) : Exception(kind.ToString())
{
    public DeliveryErrorKind Kind { get; } = kind;
    public TimeSpan? RetryAfter { get; } = retryAfter;
}

public interface IAlertChannel
{
    AlertChannel Channel { get; }
    Task SendAsync(AlertMessage message, Preferences preferences, CancellationToken ct = default);
}

/// <summary>freedesktop.org desktop notifications.</summary>
public sealed class DesktopChannel(string? address = null) : IAlertChannel
{
    public AlertChannel Channel => AlertChannel.Desktop;

    public async Task SendAsync(AlertMessage message, Preferences preferences, CancellationToken ct = default)
    {
        try
        {
            using var bus = new DBusConnection(address ?? DBusAddress.Session ?? throw new DeliveryException(DeliveryErrorKind.Unavailable));
            await bus.ConnectAsync();
            await bus.CallMethodAsync(Build(bus, message)).WaitAsync(TimeSpan.FromSeconds(20), ct);
        }
        catch (Exception e) when (e is DBusExceptionBase or TimeoutException or IOException or System.Net.Sockets.SocketException)
        {
            throw new DeliveryException(DeliveryErrorKind.Unavailable);
        }
    }

    private static MessageBuffer Build(DBusConnection bus, AlertMessage message)
    {
        using var w = bus.GetMessageWriter();
        w.WriteMethodCallHeader("org.freedesktop.Notifications", "/org/freedesktop/Notifications", "org.freedesktop.Notifications", "Notify", "susssasa{sv}i");
        w.WriteString("CentinelaCVE");
        w.WriteUInt32(0);
        w.WriteString("security-high");
        w.WriteString(message.Title);
        // The body accepts markup, and package names come from outside.
        w.WriteString(WebUtility.HtmlEncode(message.Body));
        w.WriteArray(Array.Empty<string>());
        w.WriteDictionary(new Dictionary<string, VariantValue> { ["urgency"] = (byte)1, ["category"] = "network" });
        w.WriteInt32(-1);
        return w.CreateMessage();
    }
}

public sealed partial class TelegramChannel(HttpClient client, ISecretStore secrets) : IAlertChannel
{
    public AlertChannel Channel => AlertChannel.Telegram;

    [GeneratedRegex(@"^\d{3,20}:[A-Za-z0-9_-]{20,100}$", RegexOptions.CultureInvariant, 250)]
    private static partial Regex Token();

    /// <summary>A number, negative for groups, or the public name of a channel.</summary>
    [GeneratedRegex(@"^(-?\d{1,20}|@[A-Za-z0-9_]{4,40})$", RegexOptions.CultureInvariant, 250)]
    private static partial Regex Chat();

    public static bool IsToken(string text) => Token().IsMatch(text);
    public static bool IsChat(string text) => Chat().IsMatch(text);

    public async Task SendAsync(AlertMessage message, Preferences preferences, CancellationToken ct = default)
    {
        string? token;
        try { token = await secrets.GetAsync(SecretNames.TelegramToken, ct); }
        catch (KeyringUnavailableException) { throw new DeliveryException(DeliveryErrorKind.Keyring); }
        if (token is null || !IsToken(token) || !IsChat(preferences.Telegram.ChatId)) throw new DeliveryException(DeliveryErrorKind.NotConfigured);

        var text = $"{message.Title}\n\n{message.Body}";
        try
        {
            // Plain text, without parse_mode, so nothing in a package name is interpreted.
            using var response = await client.PostAsJsonAsync($"https://api.telegram.org/bot{token}/sendMessage",
                new { chat_id = preferences.Telegram.ChatId, text = text.Length > 4000 ? text[..4000] : text, link_preview_options = new { is_disabled = true } }, ct);
            if (response.IsSuccessStatusCode) return;
            throw new DeliveryException(response.StatusCode switch
            {
                HttpStatusCode.TooManyRequests => DeliveryErrorKind.RateLimited,
                HttpStatusCode.Unauthorized or HttpStatusCode.NotFound => DeliveryErrorKind.Credentials,
                HttpStatusCode.BadRequest or HttpStatusCode.Forbidden => DeliveryErrorKind.Rejected,
                _ => DeliveryErrorKind.Network,
            }, response.StatusCode == HttpStatusCode.TooManyRequests ? await RetryAfterAsync(response, ct) : null);
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            throw new DeliveryException(DeliveryErrorKind.Network);
        }
    }

    /// <summary>The chat of the last message written to the bot, so the user does not have to find out its number.</summary>
    public async Task<string?> FindChatAsync(string? typedToken, CancellationToken ct = default)
    {
        string? token;
        try { token = typedToken ?? await secrets.GetAsync(SecretNames.TelegramToken, ct); }
        catch (KeyringUnavailableException) { throw new DeliveryException(DeliveryErrorKind.Keyring); }
        if (token is null || !IsToken(token)) throw new DeliveryException(DeliveryErrorKind.NotConfigured);
        try
        {
            using var response = await client.GetAsync($"https://api.telegram.org/bot{token}/getUpdates", ct);
            if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.NotFound) throw new DeliveryException(DeliveryErrorKind.Credentials);
            if (!response.IsSuccessStatusCode) throw new DeliveryException(DeliveryErrorKind.Network);
            using var doc = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
            return doc.RootElement.GetProperty("result").EnumerateArray()
                .Select(u => u.TryGetProperty("message", out var m) ? m.GetProperty("chat").GetProperty("id").GetInt64().ToString(System.Globalization.CultureInfo.InvariantCulture) : null)
                .LastOrDefault(id => id is not null);
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException or FormatException) { throw new DeliveryException(DeliveryErrorKind.Rejected); }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested) { throw new DeliveryException(DeliveryErrorKind.Network); }
    }

    private static async Task<TimeSpan?> RetryAfterAsync(HttpResponseMessage response, CancellationToken ct)
    {
        try
        {
            using var doc = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
            return TimeSpan.FromSeconds(Math.Clamp(doc.RootElement.GetProperty("parameters").GetProperty("retry_after").GetInt32(), 1, 86400));
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException or FormatException) { return null; }
    }
}

public sealed class MailChannel(ISecretStore secrets) : IAlertChannel
{
    public AlertChannel Channel => AlertChannel.Mail;

    public static bool IsValid(MailOptions m) =>
        Uri.CheckHostName(m.Host) != UriHostNameType.Unknown && m.Port is > 0 and < 65536
        && MailboxAddress.TryParse(m.To, out _) && MailboxAddress.TryParse(Sender(m), out _);

    private static string Sender(MailOptions m) => m.From.Length > 0 ? m.From : m.User;

    public static MimeMessage Compose(AlertMessage message, MailOptions m)
    {
        var mail = new MimeMessage { Subject = "CentinelaCVE: " + message.Title, Body = new TextPart("plain") { Text = message.Body + "\n\n" + Messages.Get("Alert_MailFooter") } };
        var from = MailboxAddress.Parse(Sender(m));
        mail.From.Add(new MailboxAddress("CentinelaCVE", from.Address));
        mail.To.Add(MailboxAddress.Parse(m.To));
        // By default the identifier carries the name of this computer.
        mail.MessageId = $"{Guid.NewGuid():N}@centinelacve.invalid";
        return mail;
    }

    public async Task SendAsync(AlertMessage message, Preferences preferences, CancellationToken ct = default)
    {
        var m = preferences.Mail;
        if (!IsValid(m)) throw new DeliveryException(DeliveryErrorKind.NotConfigured);
        string? password;
        try { password = m.User.Length > 0 ? await secrets.GetAsync(SecretNames.MailPassword, ct) : null; }
        catch (KeyringUnavailableException) { throw new DeliveryException(DeliveryErrorKind.Keyring); }
        if (m.User.Length > 0 && password is null) throw new DeliveryException(DeliveryErrorKind.NotConfigured);

        // The greeting would also announce the name of this computer.
        using var client = new SmtpClient { Timeout = 30_000, LocalDomain = "[127.0.0.1]" };
        try
        {
            // Encryption is required: without it, the password and the message would travel in the clear.
            await client.ConnectAsync(m.Host, m.Port, m.Port == 465 ? SecureSocketOptions.SslOnConnect : SecureSocketOptions.StartTls, ct);
            if (password is not null) await client.AuthenticateAsync(m.User, password, ct);
            await client.SendAsync(new SmtpSendRequest(Compose(message, m)), ct);
            await client.DisconnectAsync(true, ct);
        }
        catch (Exception e) when (!ct.IsCancellationRequested)
        {
            throw new DeliveryException(e switch
            {
                MailKit.Security.AuthenticationException => DeliveryErrorKind.Credentials,
                SslHandshakeException or System.Security.Authentication.AuthenticationException or NotSupportedException => DeliveryErrorKind.Encryption,
                SmtpCommandException => DeliveryErrorKind.Rejected,
                _ => DeliveryErrorKind.Network,
            });
        }
    }
}
