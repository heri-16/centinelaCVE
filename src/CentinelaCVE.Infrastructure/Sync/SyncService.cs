using System.Net.Http;
using System.Text.Json;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Sources;
using Microsoft.EntityFrameworkCore;

namespace CentinelaCVE.Infrastructure.Sync;

public enum SyncOutcome { Completed, CompletedWithErrors, AlreadyRunning }

/// <summary>Runs the given sources in turn. One failing source keeps its previous data and does not stop the rest.</summary>
public sealed class SyncService(Database database, AppPaths paths, TimeProvider clock)
{
    public async Task<SyncOutcome> RunAsync(IEnumerable<ISource> sources, IProgress<SyncProgress>? progress, CancellationToken ct)
    {
        // Also held by the background agent, so both never write at once. The system frees it if a process dies.
        FileStream guard;
        try { guard = new FileStream(paths.SyncLock, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
        catch (IOException) { return SyncOutcome.AlreadyRunning; }

        await using (guard)
        {
            var failed = false;
            await using var connection = await database.OpenCatalogConnectionAsync(ct);
            foreach (var source in sources)
            {
                await using var db = database.OpenCatalog();
                var state = await db.Sources.FindAsync([source.Id], ct);
                if (state is null) db.Sources.Add(state = new SourceState { Source = source.Id });
                state.LastAttemptAt = clock.GetUtcNow().UtcDateTime;
                try
                {
                    await source.SyncAsync(connection, state, progress, ct);
                    state.LastSuccessAt = clock.GetUtcNow().UtcDateTime;
                    state.LastError = SyncErrorKind.None;
                    progress?.Report(new(source.Id, SyncStage.Done));
                }
                catch (Exception e) when (!ct.IsCancellationRequested)
                {
                    failed = true;
                    state.LastError = Classify(e);
                    progress?.Report(new(source.Id, SyncStage.Failed));
                }
                finally
                {
                    // Not cancellable: a finished day of deltas keeps its cursor even when the user stops the sync.
                    await db.SaveChangesAsync(CancellationToken.None);
                }
            }

            return failed ? SyncOutcome.CompletedWithErrors : SyncOutcome.Completed;
        }
    }

    public static SyncErrorKind Classify(Exception e) => e switch
    {
        RateLimitedException => SyncErrorKind.RateLimited,
        InsufficientDiskSpaceException => SyncErrorKind.DiskSpace,
        Microsoft.Data.Sqlite.SqliteException { SqliteErrorCode: 13 } => SyncErrorKind.DiskSpace,
        HttpRequestException or OperationCanceledException or HttpIOException => SyncErrorKind.Network,
        InvalidDataException or JsonException or KeyNotFoundException or FormatException or System.Xml.XmlException or SharpCompress.Common.SharpCompressException => SyncErrorKind.InvalidData,
        _ => SyncErrorKind.Unexpected,
    };
}
