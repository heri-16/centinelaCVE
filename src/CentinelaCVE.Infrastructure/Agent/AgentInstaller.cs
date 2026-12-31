using System.Diagnostics;
using CentinelaCVE.Infrastructure.Localization;

namespace CentinelaCVE.Infrastructure.Agent;

public sealed class AgentUnavailableException() : Exception("The system cannot run the agent for this user");

/// <summary>
/// Registers the background agent as a systemd user timer, without root. The timer wakes a short process,
/// so nothing stays in memory between checks.
/// </summary>
public sealed class AgentInstaller(string? unitFolder = null, string? program = null, Func<string[], CancellationToken, Task<int>>? systemctl = null, bool? isAppImage = null) : IBackgroundAgent
{
    public const string Name = "centinelacve-agent";

    private readonly string _folder = unitFolder ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData, Environment.SpecialFolderOption.DoNotVerify), "systemd", "user");
    private readonly Func<string[], CancellationToken, Task<int>> _systemctl = systemctl ?? RunAsync;

    private string ServiceFile => Path.Combine(_folder, Name + ".service");
    private string TimerFile => Path.Combine(_folder, Name + ".timer");

    public bool IsInstalled => File.Exists(TimerFile);

    /// <summary>An AppImage is mounted at a different path every time, so the unit must point to the file itself.</summary>
    private static string? AppImage() => Environment.GetEnvironmentVariable("APPIMAGE") is { Length: > 0 } image && File.Exists(image) ? image : null;

    private readonly string _program = program ?? AppImage() ?? Path.Combine(AppContext.BaseDirectory, "CentinelaCVE.Agent");
    private readonly bool _isAppImage = isAppImage ?? (program is null && AppImage() is not null);

    /// <summary>systemd expands "%" and "$" and splits by spaces.</summary>
    public static string Quote(string text) =>
        "\"" + text.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("%", "%%").Replace("$", "$$") + "\"";

    public string ServiceUnit()
    {
        // The service does not inherit the variables of the desktop session.
        var variables = new[] { "DOTNET_ROOT", "XDG_DATA_HOME" }
            .Select(n => (Name: n, Value: Environment.GetEnvironmentVariable(n))).Where(v => !string.IsNullOrEmpty(v.Value) && !v.Value.Contains('\n'))
            .Select(v => $"Environment={Quote($"{v.Name}={v.Value}").Replace("$$", "$")}\n");
        return $"""
            [Unit]
            Description={Messages.Get("Unit_Service")}
            # Silent once the application has been removed.
            ConditionPathExists={_program.Replace("%", "%%")}

            [Service]
            Type=oneshot
            ExecStart={Quote(_program)}{(_isAppImage ? " --agent" : "")}
            {string.Concat(variables)}TimeoutStartSec=2h
            Nice=10
            IOSchedulingClass=idle
            {(_isAppImage ? "# An AppImage is mounted with fusermount, which needs its own privileges." : "NoNewPrivileges=yes")}

            """;
    }

    public static string TimerUnit() => $"""
        [Unit]
        Description={Messages.Get("Unit_Timer")}

        [Timer]
        OnStartupSec=3min
        OnUnitInactiveSec=15min
        AccuracySec=1min

        [Install]
        WantedBy=timers.target

        """;

    public async Task EnableAsync(CancellationToken ct = default)
    {
        Directory.CreateDirectory(_folder);
        await File.WriteAllTextAsync(ServiceFile, ServiceUnit(), ct);
        await File.WriteAllTextAsync(TimerFile, TimerUnit(), ct);
        if (await _systemctl(["daemon-reload"], ct) == 0 && await _systemctl(["enable", "--now", Name + ".timer"], ct) == 0) return;
        DeleteFiles();
        throw new AgentUnavailableException();
    }

    public async Task DisableAsync(CancellationToken ct = default)
    {
        if (!IsInstalled) return;
        await _systemctl(["disable", "--now", Name + ".timer"], ct);
        DeleteFiles();
        await _systemctl(["daemon-reload"], ct);
    }

    /// <summary>After an update or a move of the application, the unit must point to the new place.</summary>
    public async Task RefreshAsync(CancellationToken ct = default)
    {
        if (!IsInstalled || File.Exists(ServiceFile) && await File.ReadAllTextAsync(ServiceFile, ct) == ServiceUnit() && await File.ReadAllTextAsync(TimerFile, ct) == TimerUnit()) return;
        await EnableAsync(ct);
    }

    private void DeleteFiles()
    {
        File.Delete(ServiceFile);
        File.Delete(TimerFile);
    }

    private static async Task<int> RunAsync(string[] arguments, CancellationToken ct)
    {
        var start = new ProcessStartInfo("systemctl") { UseShellExecute = false, RedirectStandardError = true, RedirectStandardOutput = true };
        start.ArgumentList.Add("--user");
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
            return -1; // systemctl does not exist.
        }
    }
}
