using System.Globalization;
using System.Runtime.InteropServices;
using CentinelaCVE.Infrastructure;

namespace CentinelaCVE.Agent;

/// <summary>One check in the background: synchronizes if it is time and sends pending alerts. systemd starts it every few minutes.</summary>
public static class AgentProgram
{
    public static async Task<int> Main()
    {
        CultureInfo.DefaultThreadCurrentCulture = CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("es-ES");
        CultureInfo.DefaultThreadCurrentUICulture = CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture;
        using var stop = new CancellationTokenSource();
        using var term = PosixSignalRegistration.Create(PosixSignal.SIGTERM, c => { c.Cancel = true; stop.Cancel(); });
        try
        {
            // The agent cannot show the window that unlocks the keyring.
            var services = new AppServices(new AppPaths(), canPrompt: false);
            await services.Database.InitializeAsync(stop.Token);
            if (await services.Cycle.IsDueAsync(stop.Token)) Console.WriteLine(await services.Cycle.RunAsync(ct: stop.Token));
            else await services.Delivery.SendPendingAsync(stop.Token);
            return 0;
        }
        catch (OperationCanceledException)
        {
            return 0;
        }
        catch (Exception e)
        {
            // Only the type goes to the system journal: a message could carry data of the user.
            Console.Error.WriteLine(e.GetType().Name);
            return 1;
        }
    }
}
