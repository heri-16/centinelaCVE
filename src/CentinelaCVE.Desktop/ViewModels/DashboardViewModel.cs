using System.Globalization;
using CentinelaCVE.Core;
using CentinelaCVE.Desktop.Controls;
using CentinelaCVE.Desktop.Localization;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Inventory;
using CentinelaCVE.Infrastructure.Sources;
using CentinelaCVE.Infrastructure.Sync;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CentinelaCVE.Desktop.ViewModels;

public sealed record SourceRow(string Name, string State, BadgeKind Kind, string DataDate, string Synced);

public sealed class PriorityRow(PriorityItem item, Action<CveId> open)
{
    public string Name { get; } = item.Finding.Name;
    public string Package { get; } = $"{item.Finding.Package} {item.Finding.Version}".Trim();
    public string Asset { get; } = item.OtherAssets == 0 ? item.AssetName : L.Format("Dashboard_OtherAssets", item.AssetName, item.OtherAssets);
    public string Severity { get; } = $"{Display.Severity(item.Finding.Severity)} {Display.Score(item.Finding.Score)}".Trim();
    public BadgeKind SeverityKind { get; } = Badge.For(item.Finding.Severity);
    public bool IsKev { get; } = item.Finding.IsKev;
    public string Epss { get; } = Display.Epss(item.Finding.Epss);
    public string Fixed { get; } = Display.Fixed(item.Finding.FixedVersion, item.Finding.Pocket);
    public IRelayCommand OpenCommand { get; } = new RelayCommand(() => open(CveId.FromKey(item.Finding.CveKey!.Value)), () => item.Finding.CveKey is not null);
}

public sealed partial class DashboardViewModel(AppServices services, Action<CveId> open) : ObservableObject
{
    private CancellationTokenSource? _sync;

    [ObservableProperty] private string _cveCount = "";
    [ObservableProperty] private string _kevCount = "";
    [ObservableProperty] private string _catalogText = "";
    [ObservableProperty] private bool _hasInventory;
    [ObservableProperty] private bool _hasNoInventory;
    [ObservableProperty] private string _affected = "";
    [ObservableProperty] private string _affectedHint = "";
    [ObservableProperty] private string _critical = "";
    [ObservableProperty] private string _kevFound = "";
    [ObservableProperty] private string _review = "";
    [ObservableProperty] private IReadOnlyList<PriorityRow> _first = [];
    [ObservableProperty] private bool _isEmpty;
    [ObservableProperty] private bool _hasError;
    [ObservableProperty] private IReadOnlyList<SourceRow> _sources = [];
    [ObservableProperty] private string? _status;
    [ObservableProperty] private double _progress;
    [ObservableProperty] private bool _isIndeterminate;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SyncCommand))]
    private bool _isSyncing;

    public async Task LoadAsync()
    {
        try
        {
            var summary = await Task.Run(() => services.Queries.GetSummaryAsync());
            CveCount = summary.Cves.ToString("N0", CultureInfo.CurrentCulture);
            KevCount = summary.Kev.ToString("N0", CultureInfo.CurrentCulture);
            CatalogText = L.Format("Dashboard_Catalog", CveCount, KevCount);
            IsEmpty = summary.Cves == 0;
            var inventory = await Task.Run(() => services.Inventory.GetSummaryAsync());
            HasInventory = inventory.Assets > 0;
            HasNoInventory = !HasInventory && !IsEmpty;
            Affected = Number(inventory.AffectedAssets);
            AffectedHint = L.Format("Dashboard_AffectedHint", inventory.Assets);
            Critical = Number(inventory.CriticalCves);
            KevFound = Number(inventory.KevCves);
            Review = Number(inventory.Review);
            First = [.. inventory.First.Select(i => new PriorityRow(i, open))];
            var ids = await Task.Run(() => services.Platforms.GetIdsAsync());
            Sources = [.. ids.Select(id => Row(id, summary.Sources.GetValueOrDefault(id)))];
            HasError = false;
        }
        catch (Exception)
        {
            HasError = true;
        }
    }

    private static string Number(int value) => value.ToString("N0", CultureInfo.CurrentCulture);

    private static SourceRow Row(string id, SourceState? s)
    {
        var (state, kind) = s switch
        {
            { LastError: not SyncErrorKind.None } when s.DataDate is not null => (L.Format("SourceState_Failed", L.Get("Error_" + s.LastError)), BadgeKind.Medium),
            { LastError: not SyncErrorKind.None } => (L.Format("SourceState_FailedNoData", L.Get("Error_" + s.LastError)), BadgeKind.Medium),
            { LastSuccessAt: not null } => (L.Get("SourceState_Ok"), BadgeKind.Ok),
            _ => (L.Get("SourceState_Never"), BadgeKind.Neutral),
        };
        return new SourceRow(Display.Source(id), state, kind, Display.Date(s?.DataDate), Display.DateAndTime(s?.LastSuccessAt));
    }

    private bool CanSync() => !IsSyncing;

    [RelayCommand(CanExecute = nameof(CanSync))]
    private async Task SyncAsync()
    {
        IsSyncing = true;
        IsIndeterminate = true;
        Status = null;
        using var cts = _sync = new CancellationTokenSource();
        var progress = new Progress<SyncProgress>(Report);
        try
        {
            var outcome = await Task.Run(async () => await services.Sync.RunAsync(await services.Platforms.CreateAsync(cts.Token), progress, cts.Token));
            if (outcome != SyncOutcome.AlreadyRunning)
            {
                Status = L.Get("Inventory_Evaluating");
                IsIndeterminate = true;
                await Task.Run(() => services.Inventory.EvaluateAsync(ct: cts.Token));
            }

            IsSyncing = false;
            Status = L.Get(outcome switch
            {
                SyncOutcome.Completed => "Sync_Done",
                SyncOutcome.AlreadyRunning => "Sync_AlreadyRunning",
                _ => "Sync_DoneWithErrors",
            });
        }
        catch (OperationCanceledException)
        {
            IsSyncing = false;
            Status = L.Get("Sync_Cancelled");
        }
        catch (Exception)
        {
            IsSyncing = false;
            Status = L.Get("Sync_Error");
        }
        finally
        {
            _sync = null;
        }

        await LoadAsync();
    }

    [RelayCommand]
    public void CancelSync() => _sync?.Cancel();

    private void Report(SyncProgress p)
    {
        // Late reports can arrive after the sync has ended.
        if (!IsSyncing) return;
        if (p.Stage is SyncStage.Done or SyncStage.Failed)
        {
            _ = LoadAsync();
            return;
        }

        Status = L.Format("Sync_" + p.Stage, Display.Source(p.Source));
        IsIndeterminate = p.Fraction is null;
        Progress = (p.Fraction ?? 0) * 100;
    }
}
