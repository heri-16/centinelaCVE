using System.Globalization;
using CentinelaCVE.Desktop.Controls;
using CentinelaCVE.Desktop.Localization;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Sources;
using CentinelaCVE.Infrastructure.Sync;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CentinelaCVE.Desktop.ViewModels;

public sealed record SourceRow(string Name, string State, BadgeKind Kind, string DataDate, string Synced);

public sealed partial class DashboardViewModel(AppServices services) : ObservableObject
{
    private CancellationTokenSource? _sync;

    [ObservableProperty] private string _cveCount = "";
    [ObservableProperty] private string _kevCount = "";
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
            IsEmpty = summary.Cves == 0;
            var ids = await Task.Run(() => services.Platforms.GetIdsAsync());
            Sources = [.. ids.Select(id => Row(id, summary.Sources.GetValueOrDefault(id)))];
            HasError = false;
        }
        catch (Exception)
        {
            HasError = true;
        }
    }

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
