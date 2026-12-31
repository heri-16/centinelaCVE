using System.Diagnostics;
using System.Text.RegularExpressions;
using CentinelaCVE.Core.Inventory;
using CentinelaCVE.Core.Verdicts;

namespace CentinelaCVE.Infrastructure.Inventory;

/// <param name="SourceName">Name and version under which the distribution publishes its advisories, when known.</param>
public sealed record PackageInfo(string Name, string? Version, Platform Platform, string? SourceName = null, string? SourceVersion = null, string? Architecture = null);

public sealed record ScanResult(string Host, string System, Platform Platform, IReadOnlyList<PackageInfo> Packages);

/// <summary>Reads the installed packages without root, without a terminal and without the network.</summary>
/// <param name="root">Folder that stands for "/", so tests can use their own.</param>
public sealed partial class LocalScanner(string root = "/", Func<CancellationToken, Task<string?>>? rpmQuery = null)
{
    public Task<ScanResult> ScanAsync(IProgress<int>? progress, CancellationToken ct = default) => Task.Run(async () =>
    {
        if (OperatingSystem.IsWindows() && root == "/") return WindowsPrograms.Scan(progress, ct);
        var os = ReadOsRelease();
        var platform = SystemPlatform.Detect(os);
        var dpkg = Path.Combine(root, "var/lib/dpkg/status");
        List<PackageInfo> packages = [];
        if (File.Exists(dpkg))
        {
            using var reader = new StreamReader(dpkg);
            foreach (var p in ReadDpkg(reader, platform))
            {
                ct.ThrowIfCancellationRequested();
                packages.Add(p);
                if (packages.Count % 100 == 0) progress?.Report(packages.Count);
            }
        }

        if (packages.Count == 0 && await (rpmQuery ?? QueryRpmAsync)(ct) is { } rpm) packages = [.. ReadRpm(rpm, platform)];
        if (packages.Count == 0) throw new InvalidDataException("No package database found");
        progress?.Report(packages.Count);
        return new ScanResult(Environment.MachineName, os.GetValueOrDefault("PRETTY_NAME") ?? "Linux", platform, packages);
    }, ct);

    private IReadOnlyDictionary<string, string> ReadOsRelease()
    {
        foreach (var file in new[] { "etc/os-release", "usr/lib/os-release" })
            if (Path.Combine(root, file) is var path && File.Exists(path)) return SystemPlatform.ParseOsRelease(File.ReadAllText(path));
        return new Dictionary<string, string>();
    }

    public static IEnumerable<PackageInfo> ReadDpkg(TextReader reader, Platform platform)
    {
        var fields = new Dictionary<string, string>();
        while (true)
        {
            var line = reader.ReadLine();
            if (string.IsNullOrEmpty(line))
            {
                // Removed packages stay listed with their configuration files.
                if (fields.GetValueOrDefault("Status")?.EndsWith(" installed", StringComparison.Ordinal) == true
                    && fields.TryGetValue("Package", out var name) && fields.TryGetValue("Version", out var version))
                {
                    var (source, sourceVersion) = Source(name, version, fields.GetValueOrDefault("Source"));
                    yield return new PackageInfo(name, version, platform, source, sourceVersion, fields.GetValueOrDefault("Architecture"));
                }

                fields.Clear();
                if (line is null) yield break;
            }
            else if (line[0] is not (' ' or '\t') && line.IndexOf(':') is > 0 and var colon && line[..colon] is "Package" or "Status" or "Version" or "Source" or "Architecture")
            {
                fields[line[..colon]] = line[(colon + 1)..].Trim();
            }
        }
    }

    [GeneratedRegex(@"\+b\d+$", RegexOptions.CultureInvariant, 250)]
    private static partial Regex Rebuild();

    private static (string Name, string Version) Source(string binary, string version, string? field)
    {
        var own = Rebuild().Replace(version, "");
        if (string.IsNullOrEmpty(field)) return (binary, own);
        var parts = field.Split('(', ')');
        var name = parts[0].Trim();
        // Signed kernels are repackaged, but advisories name the kernel they come from, and the binary keeps its version.
        if (name.StartsWith("linux-signed", StringComparison.Ordinal))
            return (name["linux-signed".Length..] is "" or "-amd64" or "-arm64" or "-i386" ? "linux" : "linux" + name["linux-signed".Length..], own);
        return (name, parts.Length > 1 ? parts[1].Trim() : own);
    }

    /// <summary>Lines "name|epoch:version-release|arch". Red Hat names binary packages in its advisories, so there is no source to resolve.</summary>
    public static IEnumerable<PackageInfo> ReadRpm(string output, Platform platform) =>
        from line in output.Split('\n')
        let f = line.Trim().Split('|')
        where f.Length == 3 && f[0].Length > 0 && f[0] != "gpg-pubkey"
        select new PackageInfo(f[0], f[1], platform, Architecture: f[2]);

    private static async Task<string?> QueryRpmAsync(CancellationToken ct)
    {
        var start = new ProcessStartInfo("rpm") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (var a in new[] { "-qa", "--qf", "%{NAME}|%{EPOCHNUM}:%{VERSION}-%{RELEASE}|%{ARCH}\\n" }) start.ArgumentList.Add(a);
        try
        {
            using var process = Process.Start(start);
            if (process is null) return null;
            using var stop = ct.Register(() => { try { process.Kill(); } catch (InvalidOperationException) { } });
            var errors = process.StandardError.ReadToEndAsync(ct);
            var output = await process.StandardOutput.ReadToEndAsync(ct);
            await errors;
            await process.WaitForExitAsync(ct);
            return process.ExitCode == 0 ? output : null;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return null; // rpm is not installed.
        }
    }
}
