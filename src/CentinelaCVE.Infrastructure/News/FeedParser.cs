using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace CentinelaCVE.Infrastructure.News;

public sealed record FeedEntry(string Title, string Url, DateTime? PublishedAt);

/// <summary>RSS 2.0, RSS 1.0 (RDF) and Atom. Only headlines, dates and web links are kept; the content is never shown.</summary>
public static partial class FeedParser
{
    private static readonly string[] Formats =
        [.. new[] { "ddd, d MMM yyyy", "ddd, d MMM yy", "d MMM yyyy", "d MMM yy" }.SelectMany(d => new[] { d + " HH:mm:ss zzz", d + " HH:mm zzz" })];

    private static readonly Dictionary<string, string> Zones = new(StringComparer.OrdinalIgnoreCase)
    {
        ["GMT"] = "+00:00", ["UT"] = "+00:00", ["UTC"] = "+00:00", ["Z"] = "+00:00", ["EST"] = "-05:00", ["EDT"] = "-04:00",
        ["CST"] = "-06:00", ["CDT"] = "-05:00", ["MST"] = "-07:00", ["MDT"] = "-06:00", ["PST"] = "-08:00", ["PDT"] = "-07:00",
    };

    [GeneratedRegex("<[^>]*>", RegexOptions.CultureInvariant, 250)]
    private static partial Regex Tag();

    [GeneratedRegex(@"\s+", RegexOptions.CultureInvariant, 250)]
    private static partial Regex Space();

    /// <exception cref="InvalidDataException">The document is not a feed.</exception>
    public static (string? Title, IReadOnlyList<FeedEntry> Entries) Parse(byte[] xml, string address)
    {
        XElement root;
        try
        {
            using var reader = XmlReader.Create(new MemoryStream(xml), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, IgnoreComments = true });
            root = XDocument.Load(reader).Root!;
        }
        catch (XmlException e) { throw new InvalidDataException("Not a feed", e); }

        var isAtom = root.Name.LocalName == "feed";
        if (!isAtom && root.Name.LocalName is not ("rss" or "RDF")) throw new InvalidDataException("Not a feed");
        var items = root.Descendants().Where(e => e.Name.LocalName == (isAtom ? "entry" : "item") && e.Name.NamespaceName != "http://www.w3.org/1999/02/22-rdf-syntax-ns#");
        var title = Child(isAtom ? root : root.Elements().FirstOrDefault(e => e.Name.LocalName == "channel"), "title");

        var entries = new List<FeedEntry>();
        foreach (var item in items)
        {
            var text = Clean(Child(item, "title"));
            var link = isAtom
                ? item.Elements().Where(e => e.Name.LocalName == "link").OrderByDescending(e => (string?)e.Attribute("rel") is null or "alternate").Select(e => (string?)e.Attribute("href")).FirstOrDefault()
                : Child(item, "link");
            if (text.Length == 0 || link is null || !Uri.TryCreate(new Uri(address), link.Trim(), out var url) || !SafeUrl.IsWeb(url.AbsoluteUri) || url.AbsoluteUri.Length > 1000) continue;
            entries.Add(new(text, url.AbsoluteUri, Date(Child(item, "pubDate") ?? Child(item, "published") ?? Child(item, "date") ?? Child(item, "updated"))));
        }

        return (title is null ? null : Clean(title), [.. entries.DistinctBy(e => e.Url)]);
    }

    private static string? Child(XElement? e, string name) => e?.Elements().FirstOrDefault(c => c.Name.LocalName == name)?.Value;

    private static string Clean(string? text)
    {
        // Some feeds escape HTML inside the headline.
        var plain = Space().Replace(WebUtility.HtmlDecode(Tag().Replace(WebUtility.HtmlDecode(text ?? ""), " ")), " ").Trim();
        return plain.Length > 300 ? plain[..299] + "…" : plain;
    }

    public static DateTime? Date(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        text = text.Trim();
        var cut = text.LastIndexOf(' ');
        if (cut > 0 && Zones.TryGetValue(text[(cut + 1)..], out var zone)) text = text[..(cut + 1)] + zone;
        return DateTimeOffset.TryParseExact(text, Formats, CultureInfo.InvariantCulture, DateTimeStyles.None, out var d)
            || DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out d) ? d.UtcDateTime : null;
    }
}
