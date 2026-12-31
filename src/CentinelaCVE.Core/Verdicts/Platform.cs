using CentinelaCVE.Core.Versioning;

namespace CentinelaCVE.Core.Verdicts;

public enum PlatformKind { Unknown, Upstream, Ubuntu, Debian, Kali, RedHat, Library, Windows }

/// <param name="Id">Stable identifier kept in settings, for example "ubuntu:22.04" or "osv:PyPI".</param>
/// <param name="Release">Name the publisher uses in its data: codename, major version or ecosystem.</param>
public sealed record Platform(string Id, PlatformKind Kind, string Name, string Release, VersionScheme Scheme)
{
    /// <summary>Kali has no advisories of its own; it is rebuilt from Debian testing.</summary>
    public const string KaliBase = "forky";

    public static readonly Platform Unknown = new("unknown", PlatformKind.Unknown, "", "", VersionScheme.Unknown);
    public static readonly Platform Upstream = new("upstream", PlatformKind.Upstream, "", "", VersionScheme.Generic);

    /// <summary>Programs installed on Windows. There are no advisories per system, only the CVE List, matched by name.</summary>
    public static readonly Platform Windows = new("windows", PlatformKind.Windows, "Windows", "", VersionScheme.Generic);

    public static readonly IReadOnlyList<Platform> All =
    [
        new("ubuntu:26.04", PlatformKind.Ubuntu, "Ubuntu 26.04", "resolute", VersionScheme.Dpkg),
        new("ubuntu:24.04", PlatformKind.Ubuntu, "Ubuntu 24.04", "noble", VersionScheme.Dpkg),
        new("ubuntu:22.04", PlatformKind.Ubuntu, "Ubuntu 22.04", "jammy", VersionScheme.Dpkg),
        new("ubuntu:20.04", PlatformKind.Ubuntu, "Ubuntu 20.04", "focal", VersionScheme.Dpkg),
        new("debian:13", PlatformKind.Debian, "Debian 13", "trixie", VersionScheme.Dpkg),
        new("debian:12", PlatformKind.Debian, "Debian 12", "bookworm", VersionScheme.Dpkg),
        new("kali", PlatformKind.Kali, "Kali Linux", KaliBase, VersionScheme.Dpkg),
        new("rhel:10", PlatformKind.RedHat, "RHEL 10", "10", VersionScheme.Rpm),
        new("rhel:9", PlatformKind.RedHat, "RHEL 9", "9", VersionScheme.Rpm),
        new("rhel:8", PlatformKind.RedHat, "RHEL 8", "8", VersionScheme.Rpm),
        new("osv:PyPI", PlatformKind.Library, "Python (PyPI)", "PyPI", VersionScheme.Pep440),
        new("osv:npm", PlatformKind.Library, "JavaScript (npm)", "npm", VersionScheme.SemVer),
        new("osv:Maven", PlatformKind.Library, "Java (Maven)", "Maven", VersionScheme.Generic),
        new("osv:NuGet", PlatformKind.Library, ".NET (NuGet)", "NuGet", VersionScheme.Generic),
        new("osv:Go", PlatformKind.Library, "Go", "Go", VersionScheme.SemVer),
        new("osv:crates.io", PlatformKind.Library, "Rust (crates.io)", "crates.io", VersionScheme.SemVer),
        new("osv:Packagist", PlatformKind.Library, "PHP (Packagist)", "Packagist", VersionScheme.Generic),
        new("osv:RubyGems", PlatformKind.Library, "Ruby (RubyGems)", "RubyGems", VersionScheme.Generic),
        Windows,
        Upstream,
        Unknown,
    ];

    public static Platform? Find(string? id) => All.FirstOrDefault(p => p.Id == id);

    public bool NeedsData => Kind is not (PlatformKind.Unknown or PlatformKind.Upstream or PlatformKind.Windows);
}
