namespace CentinelaCVE.Infrastructure;

/// <summary>Turns between the window and the background agent. The system frees the lock if a process dies.</summary>
public static class FileLock
{
    public static FileStream? TryTake(string path)
    {
        try { return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
        catch (IOException) { return null; }
    }

    public static async Task<FileStream> WaitAsync(string path, CancellationToken ct)
    {
        while (true)
        {
            if (TryTake(path) is { } taken) return taken;
            await Task.Delay(200, ct);
        }
    }
}
