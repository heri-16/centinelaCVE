using System.Text.Json;
using System.Text.RegularExpressions;
using CentinelaCVE.Core;
using CentinelaCVE.Core.Verdicts;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Sources;

namespace CentinelaCVE.Infrastructure.Checks;

/// <summary>
/// Asks the distribution about one CVE, only when the user requests it. The request carries the CVE number and nothing else:
/// neither the package nor the installed version leaves the computer.
/// </summary>
public sealed partial class OnlineLookup(HttpFetcher http, Database database, TimeProvider clock)
{
    public static bool Supports(Platform p) => p.Kind is PlatformKind.Ubuntu or PlatformKind.RedHat;

    public async Task FetchAsync(Platform platform, CveId cve, CancellationToken ct = default)
    {
        var (distro, url) = platform.Kind switch
        {
            PlatformKind.Ubuntu => ("ubuntu", $"https://ubuntu.com/security/cves/{cve}.json"),
            PlatformKind.RedHat => ("redhat", $"https://security.access.redhat.com/data/csaf/v2/vex/{cve.Year}/{cve.ToString().ToLowerInvariant()}.json"),
            _ => throw new NotSupportedException(platform.Id),
        };
        var data = await http.GetAsync(url, 200_000_000, null, ct);
        using var doc = JsonDocument.Parse(data!.Content);
        var rows = (platform.Kind == PlatformKind.Ubuntu ? ReadUbuntu(doc.RootElement) : ReadRedHat(doc.RootElement)).Distinct().ToList();

        var now = clock.GetUtcNow().UtcDateTime;
        await using var connection = await database.OpenCatalogConnectionAsync(ct);
        await using var tx = connection.BeginTransaction();
        await using (var delete = connection.CreateCommand())
        {
            delete.Transaction = tx;
            delete.CommandText = "DELETE FROM DistroStatus WHERE CveKey=$c AND Distro=$d AND FetchedOnline IS NOT NULL";
            delete.Parameters.AddWithValue("$c", cve.Key);
            delete.Parameters.AddWithValue("$d", distro);
            await delete.ExecuteNonQueryAsync(ct);
        }

        using (var insert = new CatalogWriter.Statement(connection, "INSERT INTO DistroStatus (CveKey,Distro,Release,Package,Status,FixedVersion,Pocket,FetchedOnline) VALUES ($0,$1,$2,$3,$4,$5,$6,$7)", 8))
            foreach (var r in rows) insert.Run(tx, cve.Key, distro, r.Release, r.Package, (int)r.Kind, r.Fixed, r.Pocket, now);
        await tx.CommitAsync(ct);
    }

    public readonly record struct Row(string Release, string Package, StatementKind Kind, string? Fixed, string? Pocket);

    public static IEnumerable<Row> ReadUbuntu(JsonElement root)
    {
        foreach (var package in Items(root, "packages"))
        {
            if (Text(package, "name") is not { } name) continue;
            foreach (var s in Items(package, "statuses"))
            {
                if (Text(s, "release_codename") is not { } release || release == "upstream") continue;
                var pocket = Text(s, "pocket") is { } p && p != "security" ? p : null;
                var version = Text(s, "description");
                switch (Text(s, "status"))
                {
                    case "DNE": break; // The package is not in that release.
                    case "released" when version is not null: yield return new(release, name, StatementKind.FixedIn, version, pocket); break;
                    case "not-affected": yield return new(release, name, StatementKind.NotAffected, null, pocket); break;
                    case "needed" or "pending" or "deferred": yield return new(release, name, StatementKind.Affected, null, pocket); break;
                    case "needs-triage" or "in-triage": yield return new(release, name, StatementKind.MaybeAffected, null, pocket); break;
                    // "ignored" covers end of life, risky fixes and minor flaws: it does not say whether it is affected.
                    default: yield return new(release, name, StatementKind.Undetermined, null, pocket); break;
                }
            }
        }
    }

    [GeneratedRegex(@"^cpe:/[ao]:redhat:enterprise_linux:(\d+)(?::|$)", RegexOptions.CultureInvariant, 250)]
    private static partial Regex RhelCpe();

    /// <summary>Reads only what errata do not cover: flaws without a fix and products declared not affected.</summary>
    public static IEnumerable<Row> ReadRedHat(JsonElement root)
    {
        if (!root.TryGetProperty("product_tree", out var tree)) yield break;
        var majors = new Dictionary<string, string>();
        var pending = new Stack<JsonElement>(Items(tree, "branches"));
        while (pending.TryPop(out var branch))
        {
            foreach (var child in Items(branch, "branches")) pending.Push(child);
            if (branch.TryGetProperty("product", out var product) && Text(product, "product_id") is { } id
                && product.TryGetProperty("product_identification_helper", out var helper) && Text(helper, "cpe") is { } cpe
                && RhelCpe().Match(cpe) is { Success: true } m)
            {
                majors[id] = m.Groups[1].Value;
            }
        }

        var components = new Dictionary<string, (string Major, string Package)>();
        foreach (var r in Items(tree, "relationships"))
        {
            if (Text(r, "product_reference") is { } package && Text(r, "relates_to_product_reference") is { } product && majors.TryGetValue(product, out var major)
                && !package.EndsWith(".src", StringComparison.Ordinal) && package.IndexOfAny([':', '/', '@']) < 0
                && r.TryGetProperty("full_product_name", out var full) && Text(full, "product_id") is { } id)
            {
                components[id] = (major, package);
            }
        }

        foreach (var v in Items(root, "vulnerabilities"))
        {
            if (!v.TryGetProperty("product_status", out var status)) continue;
            foreach (var (name, kind) in new[] { ("known_affected", StatementKind.Affected), ("known_not_affected", StatementKind.NotAffected), ("under_investigation", StatementKind.Undetermined) })
            {
                foreach (var id in Items(status, name))
                    if (id.ValueKind == JsonValueKind.String && components.TryGetValue(id.GetString()!, out var c)) yield return new(c.Major, c.Package, kind, null, null);
            }
        }
    }

    private static IEnumerable<JsonElement> Items(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.Array ? p.EnumerateArray() : [];

    private static string? Text(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String && p.GetString() is { Length: > 0 and < 512 } s ? s : null;
}
