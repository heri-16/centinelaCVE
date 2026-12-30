using CentinelaCVE.Infrastructure.Alerts;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Secrets;
using CentinelaCVE.Infrastructure.Settings;

namespace CentinelaCVE.Infrastructure.Tests;

public sealed class FakeSecrets : ISecretStore
{
    public Dictionary<string, string> Values { get; } = [];
    public bool Locked { get; set; }

    private T Open<T>(Func<T> work) => Locked ? throw new KeyringUnavailableException() : work();
    public Task<string?> GetAsync(string name, CancellationToken ct = default) => Open(() => Task.FromResult(Values.GetValueOrDefault(name)));
    public Task SetAsync(string name, string value, CancellationToken ct = default) => Open(() => { Values[name] = value; return Task.CompletedTask; });
    public Task DeleteAsync(string name, CancellationToken ct = default) => Open(() => { Values.Remove(name); return Task.CompletedTask; });
}

public sealed class FakeChannel(AlertChannel channel) : IAlertChannel
{
    public AlertChannel Channel => channel;
    public List<AlertMessage> Sent { get; } = [];
    public DeliveryException? Failure { get; set; }

    public Task SendAsync(AlertMessage message, Preferences preferences, CancellationToken ct = default)
    {
        if (Failure is not null) throw Failure;
        Sent.Add(message);
        return Task.CompletedTask;
    }
}
