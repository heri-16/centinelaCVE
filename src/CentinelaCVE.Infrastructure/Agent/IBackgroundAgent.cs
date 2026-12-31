namespace CentinelaCVE.Infrastructure.Agent;

/// <summary>Asks the system to run the agent every few minutes, always for this user and without administrator rights.</summary>
public interface IBackgroundAgent
{
    bool IsInstalled { get; }
    Task EnableAsync(CancellationToken ct = default);
    Task DisableAsync(CancellationToken ct = default);
    /// <summary>After an update or a move of the application, the system must point to the new place.</summary>
    Task RefreshAsync(CancellationToken ct = default);
}
