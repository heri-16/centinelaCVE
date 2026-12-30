using CentinelaCVE.Core.Verdicts;

namespace CentinelaCVE.Core.Inventory;

/// <summary>Package URL (purl), the identifier SBOM files use: pkg:type/namespace/name@version?qualifiers#subpath.</summary>
public sealed record PackageUrl(string Type, string? Namespace, string Name, string? Version, IReadOnlyDictionary<string, string> Qualifiers)
{
    public static PackageUrl? Parse(string? text)
    {
        if (text is null || text.Length > 2000 || !text.StartsWith("pkg:", StringComparison.OrdinalIgnoreCase)) return null;
        var rest = text[4..].TrimStart('/').Split('#')[0];
        var qualifiers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (rest.IndexOf('?') is >= 0 and var q)
        {
            foreach (var pair in rest[(q + 1)..].Split('&'))
                if (pair.IndexOf('=') is > 0 and var e) qualifiers[pair[..e]] = Uri.UnescapeDataString(pair[(e + 1)..]);
            rest = rest[..q];
        }

        string? version = null;
        // Scoped npm names may come with a bare "@", so the version starts after the last slash.
        if (rest.LastIndexOf('@') is > 0 and var at && at > rest.LastIndexOf('/') + 1)
        {
            version = Uri.UnescapeDataString(rest[(at + 1)..]);
            rest = rest[..at];
        }

        var parts = rest.Split('/', StringSplitOptions.RemoveEmptyEntries).Select(Uri.UnescapeDataString).ToArray();
        return parts.Length < 2 ? null : new PackageUrl(parts[0].ToLowerInvariant(), parts.Length > 2 ? string.Join('/', parts[1..^1]) : null, parts[^1], version, qualifiers);
    }

    /// <summary>Platform and package name as the vulnerability sources know them; null when there is no source for this type.</summary>
    public (Platform Platform, string Name)? Resolve() => Type switch
    {
        "pypi" => Library("PyPI", Name),
        "npm" => Library("npm", Namespace is null ? Name : $"{Namespace}/{Name}"),
        "maven" when Namespace is not null => Library("Maven", $"{Namespace}:{Name}"),
        "nuget" => Library("NuGet", Name),
        "golang" => Library("Go", Namespace is null ? Name : $"{Namespace}/{Name}"),
        "cargo" => Library("crates.io", Name),
        "composer" when Namespace is not null => Library("Packagist", $"{Namespace}/{Name}"),
        "gem" => Library("RubyGems", Name),
        "deb" or "rpm" => (Distro() ?? Platform.Unknown, Name),
        _ => null,
    };

    /// <summary>"distro" is written as "ubuntu-22.04", "debian-12", "kali-2026.4" or "rhel-9.4".</summary>
    private Platform? Distro()
    {
        var distro = (Qualifiers.GetValueOrDefault("distro") ?? "").Split('-', 2);
        var id = distro[0] is "redhat" ? "rhel" : distro[0];
        return distro.Length < 2 ? null : SystemPlatform.Detect(new Dictionary<string, string> { ["ID"] = id, ["VERSION_ID"] = distro[1] });
    }

    private static (Platform, string)? Library(string ecosystem, string name) => (Platform.Find("osv:" + ecosystem)!, name);
}
