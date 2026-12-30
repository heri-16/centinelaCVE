using Avalonia;
using Avalonia.Styling;
using CentinelaCVE.Core;
using CentinelaCVE.Desktop.Localization;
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
        Dashboard = new DashboardViewModel(services);
        Search = new SearchViewModel(services.Queries, id => _ = OpenCveAsync(id));
        Check = new VulnerableViewModel(services, id => _ = OpenCveAsync(id));
        Items = [new(L.Get("Nav_Dashboard"), Dashboard), new(L.Get("Nav_Search"), Search), new(L.Get("Nav_Check"), Check)];
        Version = L.Format("Nav_Version", typeof(MainViewModel).Assembly.GetName().Version?.ToString(3));
        _selected = Items[0];
        _page = Dashboard;
    }

    public DashboardViewModel Dashboard { get; }
    public SearchViewModel Search { get; }
    public VulnerableViewModel Check { get; }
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
        if (value.Page == Search) _ = Search.EnsureLoadedAsync();
    }

    public async Task OpenCveAsync(CveId id)
    {
        var detail = new DetailViewModel(_services.Queries, id, ReturnToSection);
        Page = detail;
        await detail.LoadAsync();
    }

    /// <summary>Clicking the current section leaves the detail page.</summary>
    public void ReturnToSection()
    {
        if (Selected is not null) Page = Selected.Page;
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
