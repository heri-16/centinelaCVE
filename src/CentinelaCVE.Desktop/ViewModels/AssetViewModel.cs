using CentinelaCVE.Core;
using CentinelaCVE.Core.Verdicts;
using CentinelaCVE.Desktop.Controls;
using CentinelaCVE.Desktop.Localization;
using CentinelaCVE.Infrastructure;
using CentinelaCVE.Infrastructure.Checks;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Inventory;
using CentinelaCVE.Infrastructure.Sources;
using CentinelaCVE.Infrastructure.Sync;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CentinelaCVE.Desktop.ViewModels;

public enum ComponentState { All, Vulnerable, Review, NotAffected, NoAdvisories, NoPending }

public sealed record StateOption(string Name, ComponentState Value);

public sealed class FindingRow(InventoryFinding f, Action<CveId> open)
{
    public string Name { get; } = f.Name;
    public string? Title { get; } = f.Title;
    public string Package { get; } = f.Package;
    public string Version { get; } = f.Version ?? "";
    public string Severity { get; } = $"{Display.Severity(f.Severity)} {Display.Score(f.Score)}".Trim();
    public BadgeKind SeverityKind { get; } = Badge.For(f.Severity);
    public string Epss { get; } = Display.Epss(f.Epss);
    public string Kev { get; } = L.Get(f.IsKev ? "Common_Yes" : "Common_No");
    public BadgeKind KevKind { get; } = f.IsKev ? BadgeKind.Critical : BadgeKind.Neutral;
    public string Fixed { get; } = Display.Fixed(f.FixedVersion, f.Pocket);
    public string Source { get; } = f.Source is null ? "" : $"{Display.Source(f.Source)}, {Display.Date(f.DataDate)}";
    public IRelayCommand OpenCommand { get; } = new RelayCommand(() => open(CveId.FromKey(f.CveKey!.Value)), () => f.CveKey is not null);
}

public sealed class ComponentRow(Component c, Action<CheckQuery> explain, Func<long, Task> remove, bool canRemove)
{
    private readonly Platform _platform = Core.Verdicts.Platform.Find(c.PlatformId) ?? Core.Verdicts.Platform.Unknown;

    public string Name { get; } = c.Name;
    public string Version { get; } = c.Version ?? "";
    public string Platform => Display.Platform(_platform);
    public string State { get; } = StateOf(c) switch
    {
        ComponentState.Vulnerable when c.VulnerableCount == 1 => L.Get("AssetState_Vulnerable1"),
        ComponentState.Vulnerable => L.Format("AssetState_Vulnerable", c.VulnerableCount),
        var other => L.Get("ComponentState_" + other),
    };
    public BadgeKind StateKind { get; } = StateOf(c) switch
    {
        ComponentState.Vulnerable => BadgeKind.Critical,
        ComponentState.NotAffected => BadgeKind.Ok,
        ComponentState.Review => BadgeKind.Medium,
        _ => BadgeKind.Neutral,
    };
    public bool CanRemove { get; } = canRemove;
    public IRelayCommand ExplainCommand => new RelayCommand(() => explain(new CheckQuery(_platform, c.Name, c.Version, null, c.SourceName, c.SourceVersion)));
    public IAsyncRelayCommand RemoveCommand { get; } = new AsyncRelayCommand(() => remove(c.Id));

    public static ComponentState StateOf(Component c) => c.Verdict switch
    {
        Verdict.Vulnerable => ComponentState.Vulnerable,
        Verdict.NotAffected => ComponentState.NotAffected,
        _ when InventoryStore.NeedsReview(c.Verdict, c.Reason) => ComponentState.Review,
        _ => c.Reason is Reason.UnfixedNotPublished or Reason.NameMatchOnly ? ComponentState.NoPending : ComponentState.NoAdvisories,
    };
}

public sealed partial class AssetViewModel(AppServices services, long id, Action back, Action<CveId> openCve, Action<CheckQuery> explain) : ObservableObject
{
    private const int MaxRows = 100;
    private AssetDetail? _detail;
    private IReadOnlyList<FindingRow> _allFindings = [];
    private CancellationTokenSource? _work;

    public IReadOnlyList<PlatformOption> Platforms { get; } = [.. Core.Verdicts.Platform.All.Select(p => new PlatformOption(Display.Platform(p), p))];
    public IReadOnlyList<StateOption> States { get; } = [.. Enum.GetValues<ComponentState>().Select(s => new StateOption(L.Get("ComponentState_" + s), s))];

    [ObservableProperty] private bool _isLoading = true;
    [ObservableProperty] private bool _isLoaded;
    [ObservableProperty] private string? _message;
    [ObservableProperty] private string _name = "";
    [ObservableProperty] private string _info = "";
    [ObservableProperty] private string _counts = "";
    [ObservableProperty] private string? _missingText;
    [ObservableProperty] private IReadOnlyList<FindingRow> _findings = [];
    [ObservableProperty] private bool _hasNoFindings;
    [ObservableProperty] private bool _onlyFixable;
    [ObservableProperty] private string? _showAllText;

    [ObservableProperty] private IReadOnlyList<ComponentRow> _components = [];
    [ObservableProperty] private string? _packageFilter;
    [ObservableProperty] private StateOption? _stateFilter;
    [ObservableProperty] private string? _shownText;
    [ObservableProperty] private PlatformOption? _newPlatform;
    [ObservableProperty] private string? _newPackage;
    [ObservableProperty] private string? _newVersion;
    /// <summary>A scan replaces the list each time, so changes by hand would be lost.</summary>
    [ObservableProperty] private bool _canEditPackages;

    [ObservableProperty] private bool _isEditing;
    [ObservableProperty] private string? _editName;
    [ObservableProperty] private string? _editCompany;
    [ObservableProperty] private string? _deleteText;

    [ObservableProperty] private string? _status;
    [ObservableProperty] private double _progress;
    [ObservableProperty] private bool _isIndeterminate;
    [ObservableProperty, NotifyCanExecuteChangedFor(nameof(DownloadCommand), nameof(AddPackageCommand), nameof(DeleteCommand), nameof(SaveCommand))] private bool _isBusy;

    public async Task LoadAsync()
    {
        try
        {
            _detail = await Task.Run(() => services.Inventory.GetAssetAsync(id));
            if (_detail is null) { Message = L.Get("Asset_Missing"); IsLoaded = false; }
            else Show(_detail);
        }
        catch (Exception)
        {
            Message = L.Get("Inventory_Error");
        }
        finally
        {
            IsLoading = false;
        }
    }

    private void Show(AssetDetail d)
    {
        Name = d.Asset.Name;
        Info = string.Join(" · ", new[] { d.Asset.Company?.Name, d.Asset.System, Display.DateAndTime(d.Asset.ScannedAt) }.Where(s => !string.IsNullOrEmpty(s)));
        CanEditPackages = d.Asset.Origin != AssetOrigin.Scan;
        NewPlatform ??= Platforms.FirstOrDefault(p => p.Value.Id == d.Asset.PlatformId);
        var states = d.Components.CountBy(ComponentRow.StateOf).ToDictionary();
        Counts = L.Format("Asset_Counts", d.Components.Count.ToString("N0"), states.GetValueOrDefault(ComponentState.Review).ToString("N0"), states.GetValueOrDefault(ComponentState.NoAdvisories).ToString("N0"));
        MissingText = d.MissingPlatforms.Count == 0 ? null : L.Format("Asset_MissingData", string.Join(", ", d.MissingPlatforms.Select(Display.Platform)));
        ApplyFindings();
        Apply();
        IsLoaded = true;
    }

    private void ApplyFindings()
    {
        if (_detail is null) return;
        _allFindings = [.. _detail.Findings.Where(f => !OnlyFixable || f.FixedVersion is not null).Select(f => new FindingRow(f, openCve))];
        Findings = [.. _allFindings.Take(MaxRows / 2)];
        HasNoFindings = _allFindings.Count == 0;
        ShowMoreText();
    }

    private void ShowMoreText() =>
        ShowAllText = _allFindings.Count > Findings.Count ? L.Format("Asset_ShowMore", Findings.Count.ToString("N0"), _allFindings.Count.ToString("N0")) : null;

    partial void OnOnlyFixableChanged(bool value) => ApplyFindings();
    partial void OnPackageFilterChanged(string? value) => Apply();
    partial void OnStateFilterChanged(StateOption? value) => Apply();

    private void Apply()
    {
        if (_detail is null) return;
        var text = PackageFilter?.Trim() ?? "";
        var state = StateFilter?.Value ?? ComponentState.All;
        var found = _detail.Components.Where(c => c.Name.Contains(text, StringComparison.OrdinalIgnoreCase) && (state == ComponentState.All || ComponentRow.StateOf(c) == state)).ToList();
        Components = [.. found.OrderByDescending(c => c.VulnerableCount).Take(MaxRows).Select(c => new ComponentRow(c, explain, RemoveAsync, CanEditPackages))];
        ShownText = found.Count > MaxRows ? L.Format("Asset_Shown", MaxRows, found.Count.ToString("N0")) : null;
    }

    [RelayCommand] private void Back() => back();

    /// <summary>Rows are light, but thousands at once would block the window, so they are added in pages.</summary>
    [RelayCommand]
    private void ShowAll()
    {
        Findings = [.. _allFindings.Take(Findings.Count + 200)];
        ShowMoreText();
    }

    private bool IsFree() => !IsBusy;

    [RelayCommand(CanExecute = nameof(IsFree))]
    private Task AddPackageAsync()
    {
        var name = NewPackage?.Trim();
        if (string.IsNullOrEmpty(name)) { Status = L.Get("Check_NeedsPackage"); return Task.CompletedTask; }
        if (NewPlatform is not { } platform) { Status = L.Get("Check_NeedsPlatform"); return Task.CompletedTask; }
        var package = new PackageInfo(name, string.IsNullOrWhiteSpace(NewVersion) ? null : NewVersion.Trim(), platform.Value);
        NewPackage = NewVersion = null;
        return WorkAsync("Inventory_SaveFailed", async ct =>
        {
            await services.Inventory.AddComponentAsync(id, package, ct);
            await services.Inventory.EvaluateAsync(id, ct: ct);
            return null;
        });
    }

    private Task RemoveAsync(long component) => IsBusy ? Task.CompletedTask : WorkAsync("Inventory_SaveFailed", async ct =>
    {
        await services.Inventory.RemoveComponentAsync(component, ct);
        await services.Inventory.EvaluateAsync(id, ct: ct);
        return null;
    });

    [RelayCommand(CanExecute = nameof(IsFree))]
    private Task DownloadAsync()
    {
        var progress = new Progress<SyncProgress>(p =>
        {
            if (!IsBusy) return;
            var working = p.Stage is not (SyncStage.Done or SyncStage.Failed);
            Status = working ? L.Format("Sync_" + p.Stage, Display.Source(p.Source)) : L.Get("Inventory_Evaluating");
            IsIndeterminate = p.Fraction is null;
            Progress = (p.Fraction ?? 0) * 100;
        });
        return WorkAsync("Check_DownloadFailed", async ct => await services.DownloadAsync(_detail!.MissingPlatforms, progress, ct) switch
        {
            SyncOutcome.Completed => null,
            SyncOutcome.AlreadyRunning => L.Get("Sync_AlreadyRunning"),
            _ => L.Get("Check_DownloadFailed"),
        });
    }

    [RelayCommand]
    private void Edit()
    {
        IsEditing = !IsEditing;
        EditName = _detail?.Asset.Name;
        EditCompany = _detail?.Asset.Company?.Name;
    }

    [RelayCommand(CanExecute = nameof(IsFree))]
    private async Task SaveAsync()
    {
        var name = EditName?.Trim();
        if (string.IsNullOrEmpty(name)) { Status = L.Get("Inventory_NeedsName"); return; }
        await WorkAsync("Inventory_SaveFailed", async ct => { await services.Inventory.RenameAssetAsync(id, name, EditCompany?.Trim(), ct); return null; });
        IsEditing = false;
    }

    [RelayCommand] private void AskDelete() => DeleteText = L.Format("Asset_DeleteText", _detail!.Components.Count.ToString("N0"));
    [RelayCommand] private void Keep() => DeleteText = null;

    [RelayCommand(CanExecute = nameof(IsFree))]
    private async Task DeleteAsync()
    {
        var deleted = false;
        await WorkAsync("Inventory_SaveFailed", async ct => { await services.Inventory.DeleteAssetAsync(id, ct); deleted = true; return null; });
        if (deleted) back();
    }

    [RelayCommand] public void Cancel() => _work?.Cancel();

    private async Task WorkAsync(string failure, Func<CancellationToken, Task<string?>> work)
    {
        IsBusy = IsIndeterminate = true;
        Status = null;
        using var cts = _work = new CancellationTokenSource();
        string? message;
        try { message = await Task.Run(() => work(cts.Token), cts.Token); }
        catch (OperationCanceledException) { message = L.Get("Inventory_Cancelled"); }
        catch (Exception) { message = L.Get(failure); }
        _work = null;
        IsBusy = false;
        await LoadAsync();
        Status = message;
    }
}
