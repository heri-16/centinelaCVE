using CentinelaCVE.Core.Verdicts;

namespace CentinelaCVE.Core.Inventory;

/// <summary>Recognizes the platform of a computer from its os-release file.</summary>
public static class SystemPlatform
{
    public static IReadOnlyDictionary<string, string> ParseOsRelease(string text)
    {
        var values = new Dictionary<string, string>();
        foreach (var line in text.Split('\n'))
        {
            var equals = line.IndexOf('=');
            if (equals <= 0 || line[0] == '#') continue;
            values[line[..equals].Trim()] = line[(equals + 1)..].Trim().Trim('"', '\'');
        }

        return values;
    }

    /// <summary>
    /// Only the distributions whose own advisories are loaded. Derivatives such as Mint or Rocky rebuild packages
    /// on their own, so they stay unknown instead of borrowing a verdict.
    /// </summary>
    public static Platform Detect(IReadOnlyDictionary<string, string> os)
    {
        var version = os.GetValueOrDefault("VERSION_ID") ?? "";
        return os.GetValueOrDefault("ID") switch
        {
            "ubuntu" => Platform.Find("ubuntu:" + version),
            "debian" => Platform.Find("debian:" + version),
            "kali" => Platform.Find("kali"),
            "rhel" => Platform.Find("rhel:" + version.Split('.')[0]),
            _ => null,
        } ?? Platform.Unknown;
    }
}
