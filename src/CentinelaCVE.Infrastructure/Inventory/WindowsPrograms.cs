using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using CentinelaCVE.Core.Verdicts;
using Microsoft.Win32;

namespace CentinelaCVE.Infrastructure.Inventory;

/// <summary>The programs listed in "Installed apps", read from the registry without administrator rights.</summary>
public static partial class WindowsPrograms
{
    private const string Uninstall = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    [SupportedOSPlatform("windows")]
    public static ScanResult Scan(IProgress<int>? progress, CancellationToken ct)
    {
        var packages = new HashSet<PackageInfo>();
        foreach (var (hive, view) in new[] { (RegistryHive.LocalMachine, RegistryView.Registry64), (RegistryHive.LocalMachine, RegistryView.Registry32), (RegistryHive.CurrentUser, RegistryView.Default) })
        {
            using var root = RegistryKey.OpenBaseKey(hive, view);
            using var list = root.OpenSubKey(Uninstall);
            foreach (var id in list?.GetSubKeyNames() ?? [])
            {
                ct.ThrowIfCancellationRequested();
                using var key = list!.OpenSubKey(id);
                // Components and updates that Windows hides from the user too.
                if (key is null || key.GetValue("SystemComponent") is 1 || key.GetValue("ParentKeyName") is not null) continue;
                if (Read(key.GetValue("DisplayName") as string, key.GetValue("DisplayVersion") as string) is { } p) packages.Add(p);
            }
        }

        progress?.Report(packages.Count);
        return new ScanResult(Environment.MachineName, RuntimeInformation.OSDescription.Trim(), Platform.Windows, [.. packages.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)]);
    }

    /// <summary>
    /// "Mozilla Firefox (x64 es-ES)" and "7-Zip 24.08 (x64)" are published as "Mozilla Firefox" and "7-Zip".
    /// The version in the name wins: Python 3.12.1 registers itself as 3.12.1150.0, which would look newer than 3.12.2.
    /// </summary>
    public static PackageInfo? Read(string? name, string? version)
    {
        if (string.IsNullOrWhiteSpace(name)) return null;
        var clean = Notes().Replace(name, " ").Trim();
        if (TrailingVersion().Match(clean) is { Success: true, Index: > 0 } inName)
        {
            clean = clean[..inName.Index].TrimEnd(' ', '-');
            version = inName.Groups["v"].Value;
        }

        clean = Spaces().Replace(clean, " ").Trim();
        return new PackageInfo(clean.Length > 0 ? clean : name.Trim(), string.IsNullOrWhiteSpace(version) ? null : version.Trim(), Platform.Windows);
    }

    [GeneratedRegex(@"\([^()]*\)|\b(?:x64|x86|64-bit|32-bit)\b", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, 250)]
    private static partial Regex Notes();

    /// <summary>Needs a dot: the 8 in "Java 8" or the 2022 in "Visual Studio 2022" are part of the name.</summary>
    [GeneratedRegex(@"\s(?:version\s+)?v?(?<v>\d+(?:\.\d+)+[a-z0-9]*)\s*$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, 250)]
    private static partial Regex TrailingVersion();

    [GeneratedRegex(@"\s+", RegexOptions.CultureInvariant, 250)]
    private static partial Regex Spaces();
}
