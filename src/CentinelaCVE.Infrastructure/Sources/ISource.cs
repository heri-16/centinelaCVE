using CentinelaCVE.Infrastructure.Data;
using Microsoft.Data.Sqlite;

namespace CentinelaCVE.Infrastructure.Sources;

public static class SourceIds
{
    public const string CveList = "cvelist", Kev = "kev", Epss = "epss", ExploitDb = "exploitdb";
    /// <summary>Always synchronized. Platform sources are added when the user picks a platform.</summary>
    public static readonly string[] Core = [CveList, Kev, Epss, ExploitDb];
}

public enum SyncStage { Checking, Downloading, Importing, Done, Failed }

/// <param name="Fraction">0 to 1, or null when the total is unknown.</param>
public sealed record SyncProgress(string Source, SyncStage Stage, double? Fraction = null, long Items = 0);

/// <summary>One module per publisher. Implementations update <paramref name="state"/> only after the data is stored.</summary>
public interface ISource
{
    string Id { get; }
    Task SyncAsync(SqliteConnection catalog, SourceState state, IProgress<SyncProgress>? progress, CancellationToken ct);
}
