using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using CentinelaCVE.Desktop.ViewModels;
using CentinelaCVE.Desktop.Views;
using CentinelaCVE.Infrastructure;

namespace CentinelaCVE.Desktop;

public sealed class App : Application
{
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var main = new MainViewModel(new AppServices(new AppPaths()));
            desktop.MainWindow = new MainWindow { DataContext = main };
            desktop.ShutdownRequested += (_, _) => main.Dashboard.CancelSync();
            _ = RunAsync(main);
        }

        base.OnFrameworkInitializationCompleted();
    }

    private static async Task RunAsync(MainViewModel main)
    {
        await main.StartAsync();
        await main.Settings.RefreshAgentAsync();
        while (true)
        {
            await main.TickAsync();
            await Task.Delay(TimeSpan.FromMinutes(5));
        }
    }
}
