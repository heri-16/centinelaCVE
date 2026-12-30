using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Markup.Xaml;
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

public partial class DetailView : UserControl
{
    public DetailView()
    {
        AvaloniaXamlLoader.Load(this);
        AddHandler(Button.ClickEvent, OpenLink);
    }

    private async void OpenLink(object? sender, RoutedEventArgs e)
    {
        if (e.Source is not Button { Tag: string url } || !SafeUrl.IsWeb(url)) return;
        try { if (TopLevel.GetTopLevel(this) is { } top) await top.Launcher.LaunchUriAsync(new Uri(url)); }
        catch (Exception) { /* No browser available: the address stays visible on screen. */ }
    }
}
