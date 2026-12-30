using Avalonia;
using Avalonia.Styling;
using CentinelaCVE.Core;
using CentinelaCVE.Desktop.Localization;
using CentinelaCVE.Infrastructure;
using CentinelaCVE.Infrastructure.Checks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CentinelaCVE.Desktop.ViewModels;

public sealed partial class NavItem(string title, ObservableObject page) : ObservableObject
{
    [ObservableProperty] private string _title = title;
    public ObservableObject Page { get; } = page;
}

public sealed partial class MainViewModel : ObservableObject
{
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
        Alerts = new AlertsViewModel(services, id => _ = OpenCveAsync(id), ShowUnread);
        Assistant = new AssistantViewModel(services, Explain, data =>
        {
            Check!.Prefill(data.Platform, data.Package, data.Version, data.Cve);
            Go(Check);
        }, id => _ = OpenCveAsync(id), () => Go(Settings!));
        Settings = new SettingsViewModel(services);
        Items = [new(L.Get("Nav_Dashboard"), Dashboard), new(L.Get("Nav_Search"), Search), new(L.Get("Nav_Check"), Check), new(L.Get("Nav_Inventory"), Inventory),
            new(L.Get("Nav_Alerts"), Alerts), new(L.Get("Nav_Assistant"), Assistant), new(L.Get("Nav_Settings"), Settings)];
        Version = L.Format("Nav_Version", typeof(MainViewModel).Assembly.GetName().Version?.ToString(3));
        _selected = Items[0];
        _page = Dashboard;
    }

    public DashboardViewModel Dashboard { get; }
    public SearchViewModel Search { get; }
    public VulnerableViewModel Check { get; }
    public InventoryViewModel Inventory { get; }
    public AlertsViewModel Alerts { get; }
    public AssistantViewModel Assistant { get; }
    public SettingsViewModel Settings { get; }
    public IReadOnlyList<NavItem> Items { get; }
    public string Version { get; }

    public async Task StartAsync()
    {
        try
        {
            await Task.Run(() => _services.Database.InitializeAsync());
            if (await Task.Run(() => _services.Settings.GetAsync(Theme.Key)) is { } theme) Theme.Apply(theme);
        }
        catch (Exception)
        {
            StartupError = L.Format("Startup_Error", _services.Paths.Root);
            return;
        }

        await Dashboard.LoadAsync();
        await Alerts.CountAsync();
    }

    /// <summary>Called every few minutes while the window is open: synchronizes if it is time and shows what the agent found.</summary>
    public async Task TickAsync()
    {
        if (StartupError is not null) return;
        try
        {
            if (Dashboard.SyncCommand.CanExecute(null) && await Task.Run(() => _services.Cycle.IsDueAsync())) await Dashboard.SyncCommand.ExecuteAsync(null);
            else await Task.Run(() => _services.Delivery.SendPendingAsync());
            if (Page == Alerts) await Task.WhenAll(Alerts.LoadAsync(), Alerts.News.LoadAsync());
            else await Alerts.CountAsync();
        }
        catch (Exception) { /* The next turn tries again; failures of each source are shown on the dashboard. */ }
    }

    private void ShowUnread(int count) =>
        Items.First(i => i.Page == Alerts).Title = count == 0 ? L.Get("Nav_Alerts") : L.Format("Nav_AlertsUnread", count);

    partial void OnSelectedChanged(NavItem? value)
    {
        if (value is null) return;
        Page = value.Page;
        if (value.Page == Dashboard) _ = Dashboard.LoadAsync();
        if (value.Page == Inventory) _ = Inventory.LoadAsync();
        if (value.Page == Alerts) _ = Task.WhenAll(Alerts.LoadAsync(), Alerts.News.OpenAsync());
        if (value.Page == Assistant) _ = Assistant.LoadAsync();
        if (value.Page == Settings) _ = Settings.LoadAsync();
        if (value.Page == Search) _ = Search.EnsureLoadedAsync();
    }

    private void OpenAsset(long id)
    {
        var asset = new AssetViewModel(_services, id, ReturnToSection, cve => _ = OpenCveAsync(cve), Explain);
        Page = asset;
        _ = asset.LoadAsync();
    }

    private void Go(ObservableObject page) => Selected = Items.First(i => i.Page == page);

    private void Explain(CheckQuery query)
    {
        Go(Check);
        _ = Check.ExplainAsync(query);
    }

    public async Task OpenCveAsync(CveId id)
    {
        // Back goes to where the user was, including the page of a computer.
        var from = Page;
        var detail = new DetailViewModel(_services.Queries, _services.Nvd, id, () => Page = from);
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
        var theme = dark ? Theme.Dark : Theme.Light;
        Theme.Apply(theme);
        if (Page == Settings) Settings.SelectTheme(theme);
        try { await Task.Run(() => _services.Settings.SetAsync(Theme.Key, theme)); }
        catch (Exception) { /* The theme still applies to this session. */ }
    }
}

public static class Theme
{
    public const string Key = "theme", System = "system", Light = "light", Dark = "dark";

    public static void Apply(string? theme)
    {
        if (Application.Current is { } app) app.RequestedThemeVariant = theme switch { Dark => ThemeVariant.Dark, Light => ThemeVariant.Light, _ => ThemeVariant.Default };
    }
}
