using System.Text.Json;
using System.Xml;
using CentinelaCVE.Core.Verdicts;
using CentinelaCVE.Desktop.Controls;
using CentinelaCVE.Desktop.Localization;
using CentinelaCVE.Infrastructure;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Inventory;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CentinelaCVE.Desktop.ViewModels;

public sealed class AssetRow(AssetSummary a, Action<long> open)
{
    public string Name { get; } = a.Name;
    public string Company { get; } = a.Company ?? "";
    public string System { get; } = a.System;
    public string Technologies { get; } = $"{a.Components:N0} ({L.Get("Origin_" + a.Origin)})";
    public string State { get; } = a switch
    {
        { Components: 0 } => L.Get("AssetState_Empty"),
        { EvaluatedAt: null } => L.Get("AssetState_Pending"),
        { Vulnerable: 1 } => L.Get("AssetState_Vulnerable1"),
        { Vulnerable: > 1 } => L.Format("AssetState_Vulnerable", a.Vulnerable.ToString("N0")),
        { Review: > 0 } => L.Format("AssetState_Review", a.Review.ToString("N0")),
        _ => L.Get("AssetState_None"),
    };
    /// <summary>Never green: the absence of known flaws is not a guarantee.</summary>
    public BadgeKind StateKind { get; } = a.EvaluatedAt is null ? BadgeKind.Neutral : a.Vulnerable > 0 ? BadgeKind.Critical : a.Review > 0 ? BadgeKind.Medium : BadgeKind.Neutral;
    public string Changed { get; } = Display.DateAndTime(a.ScannedAt);
    public IRelayCommand OpenCommand { get; } = new RelayCommand(() => open(a.Id));
}

public sealed partial class InventoryViewModel(AppServices services, Action<long> open) : ObservableObject
{
    private IReadOnlyList<AssetSummary> _all = [];
    private CancellationTokenSource? _work;

    /// <summary>Systems with their own advisories. A library registry is not a system.</summary>
    public IReadOnlyList<PlatformOption> Systems { get; } =
        [.. Platform.All.Where(p => p.Kind is not (PlatformKind.Library or PlatformKind.Upstream)).Select(p => new PlatformOption(Display.Platform(p), p))];

    [ObservableProperty] private IReadOnlyList<AssetRow> _rows = [];
    [ObservableProperty] private IReadOnlyList<string> _companies = [L.Get("Inventory_AllCompanies")];
    [ObservableProperty] private int _companyIndex;
    [ObservableProperty] private string? _filter;
    [ObservableProperty] private bool _isEmpty;
    [ObservableProperty] private bool _hasNoMatch;
    [ObservableProperty] private bool _hasError;

    [ObservableProperty] private string? _status;
    [ObservableProperty] private double _progress;
    [ObservableProperty] private bool _isIndeterminate;
    [ObservableProperty, NotifyCanExecuteChangedFor(nameof(ScanCommand), nameof(SaveCommand))] private bool _isBusy;

    [ObservableProperty] private bool _isAdding;
    [ObservableProperty] private string? _newName;
    [ObservableProperty] private string? _newCompany;
    [ObservableProperty] private PlatformOption? _newSystem;

    public async Task LoadAsync()
    {
        try
        {
            _all = await Task.Run(() => services.Inventory.GetAssetsAsync());
            var companies = await Task.Run(() => services.Inventory.GetCompaniesAsync());
            var selected = CompanyIndex > 0 ? Companies[CompanyIndex] : null;
            Companies = [L.Get("Inventory_AllCompanies"), .. companies];
            CompanyIndex = selected is null ? 0 : Math.Max(0, Companies.ToList().IndexOf(selected, 1));
            HasError = false;
            Apply();
        }
        catch (Exception)
        {
            HasError = true;
        }
    }

    partial void OnFilterChanged(string? value) => Apply();
    partial void OnCompanyIndexChanged(int value) => Apply();

    private void Apply()
    {
        var company = CompanyIndex > 0 && CompanyIndex < Companies.Count ? Companies[CompanyIndex] : null;
        var text = Filter?.Trim() ?? "";
        Rows = [.. _all.Where(a => (company is null || a.Company == company)
                && (a.Name.Contains(text, StringComparison.CurrentCultureIgnoreCase) || a.System.Contains(text, StringComparison.CurrentCultureIgnoreCase)))
            .OrderByDescending(a => a.Vulnerable).ThenBy(a => a.Name, StringComparer.CurrentCultureIgnoreCase).Select(a => new AssetRow(a, open))];
        IsEmpty = _all.Count == 0;
        HasNoMatch = !IsEmpty && Rows.Count == 0;
    }

    private bool IsFree() => !IsBusy;

    [RelayCommand(CanExecute = nameof(IsFree))]
    private Task ScanAsync() => WorkAsync("Inventory_ScanFailed", async ct =>
    {
        Status = L.Format("Inventory_Reading", 0);
        var reading = new Progress<int>(n => { if (IsBusy && IsIndeterminate) Status = L.Format("Inventory_Reading", n.ToString("N0")); });
        var scan = await services.Scanner.ScanAsync(reading, ct);
        var id = await Task.Run(() => services.Inventory.SaveAsync(new ImportedAsset(null, scan.Host, scan.System, scan.Platform, scan.Packages), AssetOrigin.Scan, ct), ct);
        await EvaluateAsync(id, ct);
        return null;
    });

    public Task ImportAsync(string fileName, Func<Task<Stream>> openFile) => IsBusy ? Task.CompletedTask : WorkAsync("Inventory_SaveFailed", async ct =>
    {
        Status = L.Format("Inventory_Importing", fileName);
        ImportResult result;
        await using (var stream = await openFile())
            result = await Task.Run(() => InventoryImport.Read(stream, fileName), ct);
        var origin = result.Assets.Count == 1 && !fileName.EndsWith(".csv", StringComparison.OrdinalIgnoreCase) && !fileName.EndsWith(".txt", StringComparison.OrdinalIgnoreCase) ? AssetOrigin.Sbom : AssetOrigin.Csv;
        foreach (var asset in result.Assets)
        {
            var id = await Task.Run(() => services.Inventory.SaveAsync(asset, origin, ct), ct);
            await EvaluateAsync(id, ct);
        }

        var packages = result.Assets.Sum(a => a.Packages.Count);
        return result.Skipped == 0 ? L.Format("Inventory_Imported", result.Assets.Count, packages) : L.Format("Inventory_ImportedSkipped", result.Assets.Count, packages, result.Skipped);
    });

    public void ReportPickerError() => Status = L.Get("Inventory_BadFile");

    private async Task EvaluateAsync(long id, CancellationToken ct)
    {
        Status = L.Get("Inventory_Evaluating");
        IsIndeterminate = false;
        Progress = 0;
        var progress = new Progress<double>(p => Progress = p * 100);
        await Task.Run(() => services.Inventory.EvaluateAsync(id, progress, ct: ct), ct);
        IsIndeterminate = true;
    }

    [RelayCommand]
    private void Add()
    {
        IsAdding = !IsAdding;
        Status = null;
    }

    [RelayCommand(CanExecute = nameof(IsFree))]
    private async Task SaveAsync()
    {
        var name = NewName?.Trim();
        var company = string.IsNullOrWhiteSpace(NewCompany) ? null : NewCompany.Trim();
        // Saving over an existing computer would erase its packages.
        Status = string.IsNullOrEmpty(name) ? L.Get("Inventory_NeedsName") : _all.Any(a => a.Name == name && a.Company == company) ? L.Get("Inventory_Exists") : null;
        if (Status is not null) return;
        long id = 0;
        await WorkAsync("Inventory_SaveFailed", async ct =>
        {
            var platform = NewSystem?.Value ?? Platform.Unknown;
            id = await Task.Run(() => services.Inventory.SaveAsync(new ImportedAsset(company, name!, platform.Name, platform, []), AssetOrigin.Manual, ct), ct);
            return null;
        });
        if (id == 0) return;
        IsAdding = false;
        NewName = NewCompany = null;
        open(id);
    }

    [RelayCommand]
    public void Cancel() => _work?.Cancel();

    private async Task WorkAsync(string failure, Func<CancellationToken, Task<string?>> work)
    {
        IsBusy = IsIndeterminate = true;
        using var cts = _work = new CancellationTokenSource();
        string? message;
        try { message = await work(cts.Token); }
        catch (OperationCanceledException) { message = L.Get("Inventory_Cancelled"); }
        catch (Exception e) when (failure != "Inventory_ScanFailed" && e is InvalidDataException or JsonException or XmlException) { message = L.Get("Inventory_BadFile"); }
        catch (Exception) { message = L.Get(failure); }
        _work = null;
        IsBusy = false;
        await LoadAsync();
        Status = message;
    }
}
