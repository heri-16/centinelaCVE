using CentinelaCVE.Core;
using CentinelaCVE.Desktop.Controls;
using CentinelaCVE.Desktop.Localization;
using CentinelaCVE.Infrastructure;
using CentinelaCVE.Infrastructure.Alerts;
using CentinelaCVE.Infrastructure.Data;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CentinelaCVE.Desktop.ViewModels;

public sealed class AlertRow(Alert alert, Func<long, Task> markRead, Action<CveId> open)
{
    public string Title { get; } = alert.Kind == AlertKind.Source
        ? L.Format("Alerts_Source", SourceNames.Get(alert.Name), Display.Date(alert.DataDate))
        : L.Format("Alerts_Affects", alert.Name, alert.AssetName);

    public string? Package { get; } = alert.Package is null ? null
        : alert.FixedVersion is { } v ? L.Format("Alerts_Package", alert.Package, v) : L.Format("Alerts_PackageNoFix", alert.Package);

    public string Info { get; } = $"{Display.DateAndTime(alert.CreatedAt)} · {Channels(alert.Deliveries)}";
    public string Badge { get; } = alert.Kind == AlertKind.Source ? L.Get("Alerts_System") : Display.Severity(alert.Severity);
    public BadgeKind Kind { get; } = alert.Kind == AlertKind.Source ? BadgeKind.Medium : Controls.Badge.For(alert.Severity);
    public bool CanOpen { get; } = alert.CveKey is not null;
    public bool IsKev { get; } = alert.IsKev;
    public bool IsUnread { get; } = alert.ReadAt is null;
    public string State { get; } = L.Get(alert.ReadAt is null ? "Alerts_NotRead" : "Alerts_Read");
    public BadgeKind StateKind { get; } = alert.ReadAt is null ? BadgeKind.Low : BadgeKind.Neutral;
    public IAsyncRelayCommand ReadCommand { get; } = new AsyncRelayCommand(() => markRead(alert.Id));

    public IAsyncRelayCommand OpenCommand { get; } = new AsyncRelayCommand(async () =>
    {
        await markRead(alert.Id);
        open(CveId.FromKey(alert.CveKey!.Value));
    }, () => alert.CveKey is not null);

    private static string Channels(List<AlertDelivery> deliveries) => deliveries.Count == 0 ? L.Get("Alerts_OnlyHere") : string.Join(", ", deliveries.OrderBy(d => d.Channel).Select(d =>
    {
        var name = L.Get("Channel_" + d.Channel);
        return d.DeliveredAt is not null ? name
            : d.LastError == DeliveryErrorKind.None ? L.Format("Alerts_Pending", name)
            : L.Format("Alerts_Failed", name, L.Get("Delivery_" + d.LastError));
    }));
}

public sealed partial class AlertsViewModel(AppServices services, Action<CveId> open, Action<int> unread) : ObservableObject
{
    private const int Limit = 300;

    [ObservableProperty] private IReadOnlyList<AlertRow> _rows = [];
    [ObservableProperty] private bool _isEmpty;
    [ObservableProperty] private bool _hasError;
    [ObservableProperty] private string? _limitText;
    [ObservableProperty] private int _filterIndex;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(MarkAllCommand))]
    private int _unreadCount;

    public NewsViewModel News { get; } = new(services);

    public IReadOnlyList<string> Filters { get; } = [L.Get("Alerts_All"), L.Get("Alerts_Unread")];

    partial void OnFilterIndexChanged(int value) => _ = LoadAsync();

    public async Task LoadAsync()
    {
        try
        {
            var onlyUnread = FilterIndex == 1;
            var alerts = await Task.Run(() => services.Alerts.GetAsync(onlyUnread, Limit));
            Rows = [.. alerts.Select(a => new AlertRow(a, id => MarkAsync(id), open))];
            IsEmpty = Rows.Count == 0;
            LimitText = Rows.Count == Limit ? L.Format("Alerts_Limit", Limit) : null;
            HasError = false;
        }
        catch (Exception)
        {
            HasError = true;
        }

        await CountAsync();
    }

    public async Task CountAsync()
    {
        try { unread(UnreadCount = await Task.Run(() => services.Alerts.CountUnreadAsync())); }
        catch (Exception) { /* The number is only a hint; the list shows its own errors. */ }
    }

    private bool CanMarkAll() => UnreadCount > 0;

    [RelayCommand(CanExecute = nameof(CanMarkAll))]
    private Task MarkAllAsync() => MarkAsync(null);

    private async Task MarkAsync(long? id)
    {
        try { await Task.Run(() => services.Alerts.MarkReadAsync(id)); }
        catch (Exception) { HasError = true; return; }
        await LoadAsync();
    }
}
