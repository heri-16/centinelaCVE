using Avalonia;
using Avalonia.Styling;
using CentinelaCVE.Core;
using CentinelaCVE.Desktop.Localization;
using CentinelaCVE.Infrastructure.Checks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CentinelaCVE.Desktop.ViewModels;

public sealed record NavItem(string Title, ObservableObject Page);

public sealed partial class MainViewModel : ObservableObject
{
    private const string ThemeKey = "theme";
    private readonly AppServices _services;

    [ObservableProperty] private ObservableObject? _page;
    [ObservableProperty] private NavItem? _selected;
    [ObservableProperty] private string? _startupError;

    public MainViewModel(AppServices services)
    {
        _services = services;
        Dashboard = new DashboardViewModel(services, id => _ = OpenCveAsync(id));
        Search = new SearchViewModel(services.Queries, id => _ = OpenCveAsync(id));
        Check = new VulnerableViewModel(services, id => _ = OpenCveAsync(id));
        Inventory = new InventoryViewModel(services, OpenAsset);
        Items = [new(L.Get("Nav_Dashboard"), Dashboard), new(L.Get("Nav_Search"), Search), new(L.Get("Nav_Check"), Check), new(L.Get("Nav_Inventory"), Inventory)];
        Version = L.Format("Nav_Version", typeof(MainViewModel).Assembly.GetName().Version?.ToString(3));
        _selected = Items[0];
        _page = Dashboard;
    }

    public DashboardViewModel Dashboard { get; }
    public SearchViewModel Search { get; }
    public VulnerableViewModel Check { get; }
    public InventoryViewModel Inventory { get; }
    public IReadOnlyList<NavItem> Items { get; }
    public string Version { get; }

    public async Task StartAsync()
    {
        try
        {
            await Task.Run(() => _services.Database.InitializeAsync());
            if (await Task.Run(() => _services.Settings.GetAsync(ThemeKey)) is { } theme)
                SetTheme(theme == "dark" ? ThemeVariant.Dark : ThemeVariant.Light);
        }
        catch (Exception)
        {
            StartupError = L.Format("Startup_Error", _services.Paths.Root);
            return;
        }

        await Dashboard.LoadAsync();
    }

    partial void OnSelectedChanged(NavItem? value)
    {
        if (value is null) return;
        Page = value.Page;
        if (value.Page == Dashboard) _ = Dashboard.LoadAsync();
        if (value.Page == Inventory) _ = Inventory.LoadAsync();
        if (value.Page == Search) _ = Search.EnsureLoadedAsync();
    }

    private void OpenAsset(long id)
    {
        var asset = new AssetViewModel(_services, id, ReturnToSection, cve => _ = OpenCveAsync(cve), Explain);
        Page = asset;
        _ = asset.LoadAsync();
    }

    private void Explain(CheckQuery query)
    {
        Selected = Items.First(i => i.Page == Check);
        _ = Check.ExplainAsync(query);
    }

    public async Task OpenCveAsync(CveId id)
    {
        // Back goes to where the user was, including the page of a computer.
        var from = Page;
        var detail = new DetailViewModel(_services.Queries, id, () => Page = from);
        Page = detail;
        await detail.LoadAsync();
    }

    /// <summary>Clicking the current section leaves the detail page.</summary>
    public void ReturnToSection()
    {
        if (Selected is null) return;
        Page = Selected.Page;
        if (Page == Inventory) _ = Inventory.LoadAsync();
    }

    [RelayCommand]
    private async Task ToggleThemeAsync()
    {
        var dark = Application.Current?.ActualThemeVariant != ThemeVariant.Dark;
        SetTheme(dark ? ThemeVariant.Dark : ThemeVariant.Light);
        try { await Task.Run(() => _services.Settings.SetAsync(ThemeKey, dark ? "dark" : "light")); }
        catch (Exception) { /* The theme still applies to this session. */ }
    }

    private static void SetTheme(ThemeVariant theme)
    {
        if (Application.Current is { } app) app.RequestedThemeVariant = theme;
    }
}
