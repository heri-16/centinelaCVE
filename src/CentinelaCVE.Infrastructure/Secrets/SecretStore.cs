using System.Text;
using Tmds.DBus.Protocol;

namespace CentinelaCVE.Infrastructure.Secrets;

public static class SecretNames
{
    public const string TelegramToken = "telegram-token";
    public const string MailPassword = "mail-password";
    public const string ClaudeKey = "claude-api-key";
    public const string NvdKey = "nvd-api-key";
}

/// <summary>There is no keyring, it is locked, or the user refused to open it. Secrets are never written anywhere else.</summary>
public sealed class KeyringUnavailableException(Exception? inner = null) : Exception("The system keyring is not available", inner);

public interface ISecretStore
{
    static ISecretStore ForThisSystem(bool canPrompt) => OperatingSystem.IsWindows() ? new WindowsCredentialStore() : new SecretServiceStore(canPrompt);

    Task<string?> GetAsync(string name, CancellationToken ct = default);
    Task SetAsync(string name, string value, CancellationToken ct = default);
    Task DeleteAsync(string name, CancellationToken ct = default);
}

/// <summary>freedesktop.org Secret Service: GNOME Keyring, KWallet or KeePassXC.</summary>
/// <param name="canPrompt">Whether the keyring may show its own window to be unlocked. The background agent must not.</param>
public sealed class SecretServiceStore(bool canPrompt, string? address = null) : ISecretStore
{
    private const string Bus = "org.freedesktop.secrets";
    private const string Root = "/org/freedesktop/secrets";
    private const string Service = "org.freedesktop.Secret.Service";
    private static readonly TimeSpan PromptTimeout = TimeSpan.FromMinutes(2);

    public Task<string?> GetAsync(string name, CancellationToken ct = default) => WithSessionAsync(async (bus, session) =>
    {
        if (await FindAsync(bus, name, ct) is not { } item) return null;
        var value = await bus.CallMethodAsync(Call(bus, item, "org.freedesktop.Secret.Item", "GetSecret", "o", (ref MessageWriter w) => w.WriteObjectPath(session)),
            static (Message m, object? _) =>
            {
                var r = m.GetBodyReader();
                r.AlignStruct();
                r.ReadObjectPath();
                r.ReadArrayOfByte();
                return r.ReadArrayOfByte();
            }, null).WaitAsync(ct);
        return Encoding.UTF8.GetString(value);
    });

    public Task SetAsync(string name, string value, CancellationToken ct = default) => WithSessionAsync(async (bus, session) =>
    {
        var collection = await bus.CallMethodAsync(Call(bus, Root, Service, "ReadAlias", "s", (ref MessageWriter w) => w.WriteString("default")), ReadPath, null).WaitAsync(ct);
        if (collection == "/") throw new KeyringUnavailableException();
        await UnlockAsync(bus, collection, ct);
        var (_, prompt) = await bus.CallMethodAsync(Call(bus, collection, "org.freedesktop.Secret.Collection", "CreateItem", "a{sv}(oayays)b", (ref MessageWriter w) =>
        {
            var properties = w.WriteDictionaryStart();
            w.WriteDictionaryEntryStart();
            w.WriteString("org.freedesktop.Secret.Item.Label");
            w.WriteVariantString("CentinelaCVE: " + name);
            w.WriteDictionaryEntryStart();
            w.WriteString("org.freedesktop.Secret.Item.Attributes");
            w.WriteSignature("a{ss}");
            Attributes(ref w, name);
            w.WriteDictionaryEnd(properties);
            w.WriteStructureStart();
            w.WriteObjectPath(session);
            w.WriteArray(Array.Empty<byte>());
            w.WriteArray(Encoding.UTF8.GetBytes(value));
            w.WriteString("text/plain; charset=utf8");
            w.WriteBool(true);
        }), ReadTwoPaths, null).WaitAsync(ct);
        await PromptAsync(bus, prompt, ct);
        return true;
    });

    public Task DeleteAsync(string name, CancellationToken ct = default) => WithSessionAsync(async (bus, _) =>
    {
        if (await FindAsync(bus, name, ct) is { } item)
            await PromptAsync(bus, await bus.CallMethodAsync(Call(bus, item, "org.freedesktop.Secret.Item", "Delete", null, null), ReadPath, null).WaitAsync(ct), ct);
        return true;
    });

    private delegate void Body(ref MessageWriter writer);

    private static MessageBuffer Call(DBusConnection bus, string path, string type, string member, string? signature, Body? body)
    {
        var writer = bus.GetMessageWriter();
        try
        {
            writer.WriteMethodCallHeader(Bus, path, type, member, signature);
            body?.Invoke(ref writer);
            return writer.CreateMessage();
        }
        finally
        {
            writer.Dispose();
        }
    }

    private static void Attributes(ref MessageWriter w, string name)
    {
        var start = w.WriteDictionaryStart();
        foreach (var (key, value) in new[] { ("application", "CentinelaCVE"), ("name", name) })
        {
            w.WriteDictionaryEntryStart();
            w.WriteString(key);
            w.WriteString(value);
        }

        w.WriteDictionaryEnd(start);
    }

    private static string ReadPath(Message m, object? _) => m.GetBodyReader().ReadObjectPathAsString();

    private static (string, string) ReadTwoPaths(Message m, object? _)
    {
        var r = m.GetBodyReader();
        return (r.ReadObjectPathAsString(), r.ReadObjectPathAsString());
    }

    private async Task<T> WithSessionAsync<T>(Func<DBusConnection, string, Task<T>> work)
    {
        try
        {
            using var bus = new DBusConnection(address ?? DBusAddress.Session ?? throw new KeyringUnavailableException());
            await bus.ConnectAsync();
            // "plain" is not encrypted inside the bus, which is private to this user and never leaves the computer.
            var session = await bus.CallMethodAsync(Call(bus, Root, Service, "OpenSession", "sv", (ref MessageWriter w) =>
            {
                w.WriteString("plain");
                w.WriteVariantString("");
            }), static (Message m, object? _) =>
            {
                var r = m.GetBodyReader();
                r.ReadVariantValue();
                return r.ReadObjectPathAsString();
            }, null).WaitAsync(TimeSpan.FromSeconds(20));
            return await work(bus, session);
        }
        catch (Exception e) when (e is DBusExceptionBase or TimeoutException or IOException or System.Net.Sockets.SocketException)
        {
            throw new KeyringUnavailableException(e);
        }
    }

    private async Task<string?> FindAsync(DBusConnection bus, string name, CancellationToken ct)
    {
        var (open, locked) = await bus.CallMethodAsync(Call(bus, Root, Service, "SearchItems", "a{ss}", (ref MessageWriter w) => Attributes(ref w, name)),
            static (Message m, object? _) =>
            {
                var r = m.GetBodyReader();
                return (r.ReadArrayOfObjectPath(), r.ReadArrayOfObjectPath());
            }, null).WaitAsync(ct);
        if (open.Length > 0) return open[0].ToString();
        if (locked.Length == 0) return null;
        await UnlockAsync(bus, locked[0].ToString(), ct);
        return locked[0].ToString();
    }

    private async Task UnlockAsync(DBusConnection bus, string path, CancellationToken ct)
    {
        var prompt = await bus.CallMethodAsync(Call(bus, Root, Service, "Unlock", "ao", (ref MessageWriter w) => w.WriteArray(new ObjectPath[] { new(path) })),
            static (Message m, object? _) =>
            {
                var r = m.GetBodyReader();
                r.ReadArrayOfObjectPath();
                return r.ReadObjectPathAsString();
            }, null).WaitAsync(ct);
        await PromptAsync(bus, prompt, ct);
    }

    private async Task PromptAsync(DBusConnection bus, string prompt, CancellationToken ct)
    {
        if (prompt == "/") return;
        if (!canPrompt) throw new KeyringUnavailableException();
        var done = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var watch = await bus.AddMatchAsync(new MatchRule { Type = MessageType.Signal, Interface = "org.freedesktop.Secret.Prompt", Member = "Completed", Path = prompt },
            static (Message m, object? _) => m.GetBodyReader().ReadBool(),
            (Notification<bool> n) => { if (n.HasValue) done.TrySetResult(n.Value); else done.TrySetResult(true); });
        await bus.CallMethodAsync(Call(bus, prompt, "org.freedesktop.Secret.Prompt", "Prompt", "s", (ref MessageWriter w) => w.WriteString(""))).WaitAsync(ct);
        if (await done.Task.WaitAsync(PromptTimeout, ct)) throw new KeyringUnavailableException();
    }
}
