namespace CentinelaCVE.Infrastructure;

/// <summary>Per-user locations. The catalog can be deleted and rebuilt; the user database cannot.</summary>
public sealed class AppPaths
{
    public AppPaths(string? root = null)
    {
        Root = root ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.Create),
            "CentinelaCVE");
        if (OperatingSystem.IsWindows()) Directory.CreateDirectory(Root);
        else Directory.CreateDirectory(Root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        Directory.CreateDirectory(Downloads);
    }

    public string Root { get; }
    public string Catalog => Path.Combine(Root, "catalog.db");
    public string User => Path.Combine(Root, "user.db");
    public string Downloads => Path.Combine(Root, "downloads");
    public string SetupLock => Path.Combine(Root, "setup.lock");
    public string InventoryLock => Path.Combine(Root, "inventory.lock");
    public string NewsLock => Path.Combine(Root, "news.lock");
    public string DeliveryLock => Path.Combine(Root, "delivery.lock");
    public string SyncLock => Path.Combine(Root, "sync.lock");
}
