using System.Globalization;
using Avalonia;

namespace CentinelaCVE.Desktop;

public static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        // A single-file package has one executable for both roles.
        if (args is ["--agent"]) return Agent.AgentProgram.Main().GetAwaiter().GetResult();
        // The interface is in Spanish for now; dates and numbers follow the same language.
        CultureInfo.DefaultThreadCurrentCulture = CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("es-ES");
        CultureInfo.DefaultThreadCurrentUICulture = CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture;
        return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
    }

    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>().UsePlatformDetect().WithInterFont().LogToTrace();
}
