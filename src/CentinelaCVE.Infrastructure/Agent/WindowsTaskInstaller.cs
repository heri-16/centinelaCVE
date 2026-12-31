using System.Diagnostics;
using System.Text;
using System.Xml.Linq;
using CentinelaCVE.Infrastructure.Localization;

namespace CentinelaCVE.Infrastructure.Agent;

/// <summary>
/// Registers the background agent in the Windows Task Scheduler. A copy of the task is kept with the data of the user,
/// to know without starting another program whether it exists and where it points to.
/// </summary>
public sealed class WindowsTaskInstaller(string folder, string? program = null, Func<string[], CancellationToken, Task<int>>? schtasks = null) : IBackgroundAgent
{
    /// <summary>All the users of a computer share the list of tasks.</summary>
    public static string Name => "CentinelaCVE " + Environment.UserName;

    // The window program, because one for the console would flash a black window every time.
    private readonly string _program = program ?? Path.Combine(AppContext.BaseDirectory, "CentinelaCVE.exe");
    private readonly Func<string[], CancellationToken, Task<int>> _schtasks = schtasks ?? RunAsync;

    private string TaskFile => Path.Combine(folder, "agent-task.xml");

    public bool IsInstalled => File.Exists(TaskFile);

    public string TaskXml()
    {
        XNamespace ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";
        XElement E(string name, params object[] content) => new(ns + name, content);
        var task = E("Task", new XAttribute("version", "1.2"),
            E("RegistrationInfo", E("Description", Messages.Get("Unit_Service"))),
            // Without a duration, the repetition never ends.
            E("Triggers", E("TimeTrigger", E("Repetition", E("Interval", "PT15M")), E("StartBoundary", "2026-01-01T00:00:00"), E("Enabled", "true"))),
            E("Principals", E("Principal", new XAttribute("id", "Author"),
                E("UserId", Environment.UserDomainName + "\\" + Environment.UserName), E("LogonType", "InteractiveToken"), E("RunLevel", "LeastPrivilege"))),
            E("Settings",
                E("MultipleInstancesPolicy", "IgnoreNew"), E("DisallowStartIfOnBatteries", "false"), E("StopIfGoingOnBatteries", "false"),
                E("StartWhenAvailable", "true"), E("ExecutionTimeLimit", "PT2H"), E("Priority", "7")),
            E("Actions", new XAttribute("Context", "Author"), E("Exec", E("Command", _program), E("Arguments", "--agent"))));
        return "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n" + task;
    }

    public async Task EnableAsync(CancellationToken ct = default)
    {
        Directory.CreateDirectory(folder);
        await File.WriteAllTextAsync(TaskFile, TaskXml(), Encoding.Unicode, ct);
        if (await _schtasks(["/Create", "/TN", Name, "/XML", TaskFile, "/F"], ct) == 0) return;
        File.Delete(TaskFile);
        throw new AgentUnavailableException();
    }

    public async Task DisableAsync(CancellationToken ct = default)
    {
        if (!IsInstalled) return;
        // If it is still there after a failed removal, Settings must keep showing it.
        if (await _schtasks(["/Delete", "/TN", Name, "/F"], ct) != 0 && await ExistsAsync(ct)) throw new AgentUnavailableException();
        File.Delete(TaskFile);
    }

    public async Task RefreshAsync(CancellationToken ct = default)
    {
        if (!IsInstalled) return;
        // The user removed it in the Task Scheduler: that decision is respected.
        if (!await ExistsAsync(ct)) File.Delete(TaskFile);
        else if (await File.ReadAllTextAsync(TaskFile, ct) != TaskXml()) await EnableAsync(ct);
    }

    private async Task<bool> ExistsAsync(CancellationToken ct) => await _schtasks(["/Query", "/TN", Name], ct) == 0;

    private static async Task<int> RunAsync(string[] arguments, CancellationToken ct)
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "schtasks.exe"))
            { UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true, RedirectStandardOutput = true };
        foreach (var a in arguments) start.ArgumentList.Add(a);
        try
        {
            using var process = Process.Start(start)!;
            var output = Task.WhenAll(process.StandardOutput.ReadToEndAsync(ct), process.StandardError.ReadToEndAsync(ct));
            await process.WaitForExitAsync(ct);
            await output;
            return process.ExitCode;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return -1;
        }
    }
}
