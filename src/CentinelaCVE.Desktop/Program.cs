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
        if (args is ["--remove-agent"]) return RemoveAgent();
        Languages.Apply(new AppPaths());
        return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
    }

    /// <summary>The Windows uninstaller calls it, so the scheduled task does not outlive the application.</summary>
    private static int RemoveAgent()
    {
        try
        {
            AppServices.CreateAgent(new AppPaths()).DisableAsync().GetAwaiter().GetResult();
            return 0;
        }
        catch (Exception)
        {
            return 1;
        }
    }

    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>().UsePlatformDetect().WithInterFont().LogToTrace();
}
