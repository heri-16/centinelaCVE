using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace CentinelaCVE.Infrastructure.Secrets;

/// <summary>Windows Credential Manager. Windows encrypts each entry for this user, and it does not roam to other computers.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsCredentialStore(string prefix = "CentinelaCVE:") : ISecretStore
{
    private const int Generic = 1, LocalMachine = 2, NotFound = 1168;

    public Task<string?> GetAsync(string name, CancellationToken ct = default)
    {
        if (!CredRead(prefix + name, Generic, 0, out var pointer))
            return Marshal.GetLastPInvokeError() == NotFound ? Task.FromResult<string?>(null) : throw Unavailable();
        try
        {
            var credential = Marshal.PtrToStructure<Credential>(pointer);
            var value = new byte[credential.BlobSize];
            if (value.Length > 0) Marshal.Copy(credential.Blob, value, 0, value.Length);
            return Task.FromResult<string?>(Encoding.UTF8.GetString(value));
        }
        finally { CredFree(pointer); }
    }

    public Task SetAsync(string name, string value, CancellationToken ct = default)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        var blob = Marshal.AllocHGlobal(Math.Max(1, bytes.Length));
        try
        {
            Marshal.Copy(bytes, 0, blob, bytes.Length);
            var credential = new Credential { Type = Generic, Persist = LocalMachine, TargetName = prefix + name, UserName = Environment.UserName, Blob = blob, BlobSize = bytes.Length };
            return CredWrite(ref credential, 0) ? Task.CompletedTask : throw Unavailable();
        }
        finally { Marshal.FreeHGlobal(blob); }
    }

    public Task DeleteAsync(string name, CancellationToken ct = default) =>
        CredDelete(prefix + name, Generic, 0) || Marshal.GetLastPInvokeError() == NotFound ? Task.CompletedTask : throw Unavailable();

    private static KeyringUnavailableException Unavailable() => new(new Win32Exception(Marshal.GetLastPInvokeError()));

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Credential
    {
        public int Flags, Type;
        public string TargetName;
        public string? Comment;
        public long LastWritten;
        public int BlobSize;
        public IntPtr Blob;
        public int Persist, AttributeCount;
        public IntPtr Attributes;
        public string? TargetAlias;
        public string? UserName;
    }

    [DllImport("advapi32", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CredRead(string target, int type, int flags, out IntPtr credential);

    [DllImport("advapi32", EntryPoint = "CredWriteW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CredWrite(ref Credential credential, int flags);

    [DllImport("advapi32", EntryPoint = "CredDeleteW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CredDelete(string target, int type, int flags);

    [DllImport("advapi32")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern void CredFree(IntPtr credential);
}
