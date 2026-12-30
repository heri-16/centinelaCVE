using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Markup.Xaml;
using Avalonia.Platform.Storage;
using CentinelaCVE.Desktop.Localization;
using CentinelaCVE.Desktop.ViewModels;
using CentinelaCVE.Infrastructure;

namespace CentinelaCVE.Desktop.Views;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        AvaloniaXamlLoader.Load(this);
        this.FindControl<ListBox>("Nav")!.Tapped += (_, _) => (DataContext as MainViewModel)?.ReturnToSection();
    }
}

public partial class DashboardView : UserControl
{
    public DashboardView() => AvaloniaXamlLoader.Load(this);
}

public partial class SearchView : UserControl
{
    public SearchView() => AvaloniaXamlLoader.Load(this);
}

public partial class VulnerableView : UserControl
{
    public VulnerableView() => AvaloniaXamlLoader.Load(this);
}

public partial class InventoryView : UserControl
{
    public InventoryView()
    {
        AvaloniaXamlLoader.Load(this);
        this.FindControl<Button>("ImportCsv")!.Click += (_, _) => PickAsync(false);
        this.FindControl<Button>("ImportSbom")!.Click += (_, _) => PickAsync(true);
    }

    private async void PickAsync(bool sbom)
    {
        try
        {
            if (DataContext is not InventoryViewModel inventory || TopLevel.GetTopLevel(this) is not { } top) return;
            var files = await top.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = L.Get(sbom ? "Inventory_ImportSbom" : "Inventory_ImportCsv"),
                FileTypeFilter = [sbom ? new FilePickerFileType("CycloneDX (JSON, XML)") { Patterns = ["*.json", "*.xml"] } : new FilePickerFileType("CSV") { Patterns = ["*.csv", "*.txt"] }],
            });
            if (files.Count == 1) await inventory.ImportAsync(files[0].Name, files[0].OpenReadAsync);
        }
        catch (Exception)
        {
            (DataContext as InventoryViewModel)?.ReportPickerError();
        }
    }
}

public partial class AssetView : UserControl
{
    public AssetView() => AvaloniaXamlLoader.Load(this);
}

public partial class AlertsView : UserControl
{
    public AlertsView()
    {
        AvaloniaXamlLoader.Load(this);
        AddHandler(Button.ClickEvent, WebLinks.Open);
    }
}

public partial class SettingsView : UserControl
{
    public SettingsView() => AvaloniaXamlLoader.Load(this);
}

public partial class DetailView : UserControl
{
    public DetailView()
    {
        AvaloniaXamlLoader.Load(this);
        AddHandler(Button.ClickEvent, WebLinks.Open);
    }
}

public partial class AssistantView : UserControl
{
    public AssistantView()
    {
        AvaloniaXamlLoader.Load(this);
        var scroll = this.FindControl<ScrollViewer>("Scroll")!;
        // Follows the conversation, unless the user scrolled up to read.
        scroll.ScrollChanged += (_, e) =>
        {
            if (e.ExtentDelta.Y > 0 && scroll.Offset.Y + scroll.Viewport.Height >= scroll.Extent.Height - e.ExtentDelta.Y - 40) scroll.ScrollToEnd();
        };
    }
}

/// <summary>Opens the web address in the Tag of a button in the user's browser.</summary>
public static class WebLinks
{
    public static async void Open(object? sender, RoutedEventArgs e)
    {
        if (e.Source is not Button { Tag: string url } button || !SafeUrl.IsWeb(url)) return;
        try { if (TopLevel.GetTopLevel(button) is { } top) await top.Launcher.LaunchUriAsync(new Uri(url)); }
        catch (Exception) { /* No browser available: the address stays visible on screen. */ }
    }
}
