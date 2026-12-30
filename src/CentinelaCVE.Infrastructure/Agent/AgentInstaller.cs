using System.Diagnostics;

namespace CentinelaCVE.Infrastructure.Agent;

public sealed class AgentUnavailableException() : Exception("systemd is not available for this user");

/// <summary>
/// Registers the background agent as a systemd user timer, without root. The timer wakes a short process,
/// so nothing stays in memory between checks.
/// </summary>
public sealed class AgentInstaller(string? unitFolder = null, string? command = null, Func<string[], CancellationToken, Task<int>>? systemctl = null)
{
    public const string Name = "centinelacve-agent";

    private readonly string _folder = unitFolder ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData, Environment.SpecialFolderOption.DoNotVerify), "systemd", "user");
    private readonly Func<string[], CancellationToken, Task<int>> _systemctl = systemctl ?? RunAsync;

    private string ServiceFile => Path.Combine(_folder, Name + ".service");
    private string TimerFile => Path.Combine(_folder, Name + ".timer");

    public bool IsInstalled => File.Exists(TimerFile);

    /// <summary>An AppImage is mounted at a different path every time, so the unit must point to the file itself.</summary>
    public static string DefaultCommand() =>
        Environment.GetEnvironmentVariable("APPIMAGE") is { Length: > 0 } image && File.Exists(image)
            ? Quote(image) + " --agent"
            : Quote(Path.Combine(AppContext.BaseDirectory, "CentinelaCVE.Agent"));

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
            Description=CentinelaCVE: sincronización y avisos de vulnerabilidades

            [Service]
            Type=oneshot
            ExecStart={command ?? DefaultCommand()}
            {string.Concat(variables)}TimeoutStartSec=2h
            Nice=10
            IOSchedulingClass=idle
            NoNewPrivileges=yes

            """;
    }

    public static string TimerUnit() => """
        [Unit]
        Description=CentinelaCVE: comprobación periódica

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
