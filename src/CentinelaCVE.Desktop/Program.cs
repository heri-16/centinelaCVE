using Avalonia;
using CentinelaCVE.Infrastructure;
using CentinelaCVE.Infrastructure.Localization;

namespace CentinelaCVE.Desktop;

public static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        // A single-file package has one executable for both roles.
        if (args is ["--agent"]) return Agent.AgentProgram.Main().GetAwaiter().GetResult();
        Languages.Apply(new AppPaths());
        return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
    }

    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>().UsePlatformDetect().WithInterFont().LogToTrace();
}
