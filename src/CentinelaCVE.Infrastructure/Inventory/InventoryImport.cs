using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;
using CentinelaCVE.Core.Inventory;
using CentinelaCVE.Core.Verdicts;
using CentinelaCVE.Infrastructure.Sources;

namespace CentinelaCVE.Infrastructure.Inventory;

public sealed record ImportedAsset(string? Company, string Name, string System, Platform Platform, IReadOnlyList<PackageInfo> Packages);

/// <param name="Skipped">Rows or components that could not be used. The user must know the inventory is not complete.</param>
public sealed record ImportResult(IReadOnlyList<ImportedAsset> Assets, int Skipped);

/// <summary>Reads files the user chooses. They are outside data: size, depth and lengths are limited.</summary>
public static class InventoryImport
{
    public const int MaxBytes = 50_000_000;
    private const int MaxItems = 200_000;
    private const int MaxLength = 300;

    private static readonly Dictionary<string, string> Headers = new()
    {
        ["empresa"] = "company", ["company"] = "company", ["equipo"] = "asset", ["asset"] = "asset", ["host"] = "asset",
        ["sistema"] = "system", ["system"] = "system", ["paquete"] = "package", ["package"] = "package", ["producto"] = "package",
        ["tecnologia"] = "package", ["version"] = "version",
    };

    public static ImportResult Read(Stream stream, string fileName)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = stream.Read(chunk)) > 0)
        {
            if (buffer.Length + read > MaxBytes) throw new InvalidDataException("File too large");
            buffer.Write(chunk, 0, read);
        }

        buffer.Position = 0;
        using var reader = new StreamReader(buffer, Encoding.UTF8, true);
        var text = reader.ReadToEnd();
        return text.AsSpan().TrimStart() switch
        {
            ['{', ..] => ReadSbomJson(text, fileName),
            ['<', ..] => ReadSbomXml(text, fileName),
            _ => ReadCsv(text),
        };
    }

    /// <summary>Columns in any order: empresa, equipo, sistema, paquete, version. Comma or semicolon, as spreadsheets write them.</summary>
    public static ImportResult ReadCsv(string text)
    {
        var firstLine = text.AsSpan(0, text.IndexOf('\n') is >= 0 and var n ? n : text.Length);
        var separator = firstLine.Count(';') > firstLine.Count(',') ? ';' : ',';
        using var rows = Csv.Read(new StringReader(text), separator).GetEnumerator();
        if (!rows.MoveNext()) throw new InvalidDataException("Empty CSV");
        var columns = new Dictionary<string, int>();
        for (var i = 0; i < rows.Current.Count; i++)
            if (Headers.TryGetValue(Plain(rows.Current[i]), out var name)) columns.TryAdd(name, i);
        if (!columns.ContainsKey("asset") || !columns.ContainsKey("package")) throw new InvalidDataException("Missing CSV columns");

        var assets = new Dictionary<(string?, string), (string System, Platform Platform, List<PackageInfo> Packages)>();
        int skipped = 0, count = 0;
        while (rows.MoveNext())
        {
            var row = rows.Current;
            if (row.All(string.IsNullOrWhiteSpace)) continue;
            if (++count > MaxItems) throw new InvalidDataException("Too many rows");
            if (Cell("asset") is not { } asset || Cell("package") is not { } package) { skipped++; continue; }
            var system = Cell("system") ?? "";
            var platform = FindPlatform(system);
            var key = (Cell("company"), asset);
            if (!assets.TryGetValue(key, out var entry)) assets[key] = entry = (system, platform, []);
            // One computer can mix system packages and libraries: each row keeps its own platform.
            entry.Packages.Add(new PackageInfo(package, Cell("version"), platform));

            string? Cell(string name) => columns.TryGetValue(name, out var i) && i < row.Count ? Clean(row[i]) : null;
        }

        if (assets.Count == 0) throw new InvalidDataException("CSV without usable rows");
        return new([.. assets.Select(a => new ImportedAsset(a.Key.Item1, a.Key.Item2, a.Value.System, a.Value.Platform, a.Value.Packages))], skipped);
    }

    /// <summary>Accepts the identifier ("ubuntu:22.04"), the name ("Ubuntu 22.04") or the registry ("PyPI").</summary>
    public static Platform FindPlatform(string text)
    {
        var key = Plain(text);
        if (key.Length == 0) return Platform.Unknown;
        return Platform.All.FirstOrDefault(p => p.NeedsData && (Plain(p.Id) == key || Plain(p.Name) == key || p.Kind == PlatformKind.Library && Plain(p.Release) == key))
            ?? (key is "kali" or "kali rolling" ? Platform.Find("kali")! : Platform.Unknown);
    }

    private static string Plain(string text) =>
        string.Concat(text.Trim().Normalize(NormalizationForm.FormD).Where(c => CharUnicodeInfo.GetUnicodeCategory(c) != UnicodeCategory.NonSpacingMark)).ToLowerInvariant();

    private static string? Clean(string? text)
    {
        text = text is null ? null : string.Concat(text.Where(c => !char.IsControl(c))).Trim();
        return string.IsNullOrEmpty(text) || text.Length > MaxLength ? null : text;
    }

    // ---- CycloneDX ----

    private static ImportResult ReadSbomJson(string text, string fileName)
    {
        using var doc = JsonDocument.Parse(text, new JsonDocumentOptions { MaxDepth = 64 });
        var root = doc.RootElement;
        if (Text(root, "bomFormat") != "CycloneDX") throw new InvalidDataException("Not a CycloneDX file");
        var found = new List<(string?, string?, string?)>();
        Collect(root, 0);
        var name = root.TryGetProperty("metadata", out var m) && m.ValueKind == JsonValueKind.Object && m.TryGetProperty("component", out var c) ? Text(c, "name") : null;
        return FromSbom(name, fileName, found);

        // Components can be nested inside others.
        void Collect(JsonElement parent, int depth)
        {
            if (depth > 20 || !parent.TryGetProperty("components", out var list) || list.ValueKind != JsonValueKind.Array) return;
            foreach (var item in list.EnumerateArray().Where(i => i.ValueKind == JsonValueKind.Object))
            {
                if (Text(item, "type") != "file") found.Add((Text(item, "name"), Text(item, "version"), Text(item, "purl")));
                Collect(item, depth + 1);
            }
        }

        static string? Text(JsonElement e, string property) =>
            e.ValueKind == JsonValueKind.Object && e.TryGetProperty(property, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;
    }

    private static ImportResult ReadSbomXml(string text, string fileName)
    {
        using var xml = XmlReader.Create(new StringReader(text), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaxBytes });
        var root = XDocument.Load(xml).Root!;
        if (root.Name.LocalName != "bom" || !root.Name.NamespaceName.StartsWith("http://cyclonedx.org/schema/bom/", StringComparison.Ordinal)) throw new InvalidDataException("Not a CycloneDX file");
        var ns = root.Name.Namespace;
        var components = root.Elements(ns + "components").Descendants(ns + "component").Where(c => (string?)c.Attribute("type") != "file")
            .Select(c => ((string?)c.Element(ns + "name"), (string?)c.Element(ns + "version"), (string?)c.Element(ns + "purl"))).ToList();
        return FromSbom((string?)root.Element(ns + "metadata")?.Element(ns + "component")?.Element(ns + "name"), fileName, components);
    }

    private static ImportResult FromSbom(string? name, string fileName, List<(string? Name, string? Version, string? Purl)> components)
    {
        if (components.Count > MaxItems) throw new InvalidDataException("Too many components");
        var packages = new List<PackageInfo>();
        var skipped = 0;
        foreach (var c in components)
        {
            var purl = PackageUrl.Parse(c.Purl);
            var resolved = purl?.Resolve();
            if (Clean(resolved?.Name ?? c.Name) is not { } package) { skipped++; continue; }
            var version = Clean(purl?.Version ?? c.Version);
            // Syft writes the source package as "upstream=openssl" or "upstream=lvm2@2.03.16-2".
            var upstream = purl?.Type == "deb" ? purl.Qualifiers.GetValueOrDefault("upstream")?.Split('@') : null;
            // The purl specification keeps the rpm epoch apart from the version.
            if (purl?.Type == "rpm" && version is not null && !version.Contains(':')) version = (purl.Qualifiers.GetValueOrDefault("epoch") ?? "0") + ":" + version;
            packages.Add(new PackageInfo(package, version, resolved?.Platform ?? Platform.Unknown, Clean(upstream?[0]), upstream?.Length > 1 ? Clean(upstream[1]) : null, Clean(purl?.Qualifiers.GetValueOrDefault("arch"))));
        }

        if (packages.Count == 0) throw new InvalidDataException("SBOM without components");
        var system = packages.FirstOrDefault(p => p.Platform.Kind is not (PlatformKind.Unknown or PlatformKind.Library))?.Platform ?? Platform.Unknown;
        return new([new ImportedAsset(null, Clean(name) ?? Clean(Path.GetFileNameWithoutExtension(fileName)) ?? "SBOM", system.Name, system, packages)], skipped);
    }
}
