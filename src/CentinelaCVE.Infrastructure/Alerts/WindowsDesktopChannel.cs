using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Settings;

namespace CentinelaCVE.Infrastructure.Alerts;

/// <summary>Windows notifications through a temporary icon in the notification area, which needs no registration.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsDesktopChannel : IAlertChannel
{
    /// <summary>Removing the icon also removes the notification, so it stays for a while.</summary>
    private static readonly TimeSpan Visible = TimeSpan.FromSeconds(12);

    public AlertChannel Channel => AlertChannel.Desktop;

    public Task SendAsync(AlertMessage message, Preferences preferences, CancellationToken ct = default)
    {
        var shown = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        // A foreground thread: the agent does not exit until the notification has been seen.
        new Thread(() => Show(message, shown)) { IsBackground = false, Name = "Notification" }.Start();
        return shown.Task.WaitAsync(ct);
    }

    private static void Show(AlertMessage message, TaskCompletionSource shown)
    {
        IntPtr window = 0, icon = 0;
        try
        {
            window = CreateWindowEx(0, "STATIC", "CentinelaCVE", 0, 0, 0, 0, 0, 0, 0, 0, 0);
            icon = ExtractIcon(0, Environment.ProcessPath ?? "", 0);
            if (icon <= 1) icon = LoadIcon(0, 32515); // IDI_WARNING
            var data = new NotifyIconData
            {
                Size = Marshal.SizeOf<NotifyIconData>(), Window = window, Id = 1, Icon = icon, Tip = "CentinelaCVE",
                Info = Cut(message.Body, 255), InfoTitle = Cut(message.Title, 63), InfoFlags = 2, // NIIF_WARNING
                Flags = 2 | 4, // NIF_ICON | NIF_TIP
            };
            if (window == 0 || !ShellNotifyIcon(0, ref data)) throw new DeliveryException(DeliveryErrorKind.Unavailable);
            try
            {
                data.Flags = 16; // NIF_INFO
                if (!ShellNotifyIcon(1, ref data)) throw new DeliveryException(DeliveryErrorKind.Unavailable);
                shown.TrySetResult();
                for (var end = DateTime.UtcNow + Visible; DateTime.UtcNow < end; Thread.Sleep(50))
                    while (PeekMessage(out var m, 0, 0, 0, 1)) DispatchMessage(ref m);
            }
            finally { ShellNotifyIcon(2, ref data); }
        }
        catch (Exception) { shown.TrySetException(new DeliveryException(DeliveryErrorKind.Unavailable)); }
        finally { if (window != 0) DestroyWindow(window); }
    }

    /// <summary>Windows has fixed sizes for both texts.</summary>
    public static string Cut(string text, int length) => text.Length <= length ? text : text[..(length - 1)] + "…";

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NotifyIconData
    {
        public int Size;
        public IntPtr Window;
        public int Id, Flags, CallbackMessage;
        public IntPtr Icon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string Tip;
        public int State, StateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Info;
        public int Version;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string InfoTitle;
        public int InfoFlags;
        public Guid Item;
        public IntPtr BalloonIcon;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Message
    {
        public IntPtr Window;
        public uint Id;
        public IntPtr W, L;
        public uint Time;
        public int X, Y;
        public uint Private;
    }

    [DllImport("shell32", EntryPoint = "Shell_NotifyIconW", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool ShellNotifyIcon(int action, ref NotifyIconData data);

    [DllImport("shell32", EntryPoint = "ExtractIconW", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr ExtractIcon(IntPtr instance, string file, int index);

    [DllImport("user32", EntryPoint = "LoadIconW")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr LoadIcon(IntPtr instance, IntPtr name);

    [DllImport("user32", EntryPoint = "CreateWindowExW", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr CreateWindowEx(int extended, string type, string title, int style, int x, int y, int width, int height, IntPtr parent, IntPtr menu, IntPtr instance, IntPtr data);

    [DllImport("user32")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool DestroyWindow(IntPtr window);

    [DllImport("user32", EntryPoint = "PeekMessageW")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool PeekMessage(out Message message, IntPtr window, uint first, uint last, uint remove);

    [DllImport("user32", EntryPoint = "DispatchMessageW")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr DispatchMessage(ref Message message);
}
