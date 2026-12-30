namespace CentinelaCVE.Core.Versioning;

public enum RangeMatch { Undetermined = 0, Affected = 1, Outside = 2 }

public static class RangeEvaluator
{
    /// <summary>
    /// Places an upstream version against the ranges of one CVE. This is a search aid, not a verdict:
    /// distribution (dpkg/rpm) ranges are ignored because backports make them incomparable with upstream versions.
    /// </summary>
    public static RangeMatch Evaluate(string version, IEnumerable<VersionRange> ranges)
    {
        var products = ranges
            .Where(r => VersionComparers.SchemeFor(r.VersionType) is not (VersionScheme.Rpm or VersionScheme.Dpkg))
            .GroupBy(r => (r.Vendor, r.Product, r.Package));
        bool any = false, undetermined = false;
        foreach (var product in products)
        {
            any = true;
            switch (EvaluateProduct(version, [.. product]))
            {
                case RangeMatch.Affected: return RangeMatch.Affected;
                case RangeMatch.Undetermined: undetermined = true; break;
            }
        }

        return !any || undetermined ? RangeMatch.Undetermined : RangeMatch.Outside;
    }

    private static RangeMatch EvaluateProduct(string version, List<VersionRange> ranges)
    {
        // The publisher states that no version of this product is affected.
        if (ranges.All(r => r is { Introduced: null, Fixed: null, LastAffected: null, Status: AffectedStatus.Unaffected })) return RangeMatch.Outside;

        var unknown = false;
        AffectedStatus? status = null;
        foreach (var r in ranges)
        {
            switch (Contains(version, r))
            {
                case null: unknown = true; break;
                // Contradictory data: affected wins.
                case true when status != AffectedStatus.Affected: status = r.Status; break;
            }
        }

        if (status == AffectedStatus.Affected) return RangeMatch.Affected;
        if (unknown) return RangeMatch.Undetermined;
        return (status ?? ranges[0].DefaultStatus) switch
        {
            AffectedStatus.Affected => RangeMatch.Affected,
            AffectedStatus.Unaffected => RangeMatch.Outside,
            // CVE records often omit defaultStatus. Outside every bounded affected range is outside.
            _ => status is null && ranges.All(r => r.Status == AffectedStatus.Affected) ? RangeMatch.Outside : RangeMatch.Undetermined,
        };
    }

    /// <summary>Null when the range has no usable bounds or they cannot be compared.</summary>
    public static bool? Contains(string version, VersionRange r) => Contains(VersionComparers.SchemeFor(r.VersionType), version, r);

    public static bool? Contains(VersionScheme scheme, string version, VersionRange r)
    {
        if (r.Introduced is null && r.Fixed is null && r.LastAffected is null) return null;

        int? low = r.Introduced is null or "0" ? 1 : VersionComparers.Compare(scheme, version, r.Introduced);
        if (low < 0) return false;
        int? high = null;
        var inside = true;
        if (r.Fixed is not null)
        {
            high = r.Fixed == "*" ? -1 : VersionComparers.Compare(scheme, version, r.Fixed);
            inside = high < 0;
        }
        else if (r.LastAffected is not null)
        {
            high = r.LastAffected == "*" ? -1 : VersionComparers.Compare(scheme, version, r.LastAffected);
            inside = high <= 0;
        }
        else
        {
            return null;
        }

        if (high is not null && !inside) return false;
        // The version itself must be readable, even against open bounds such as "0" and "*".
        return low is null || high is null || VersionComparers.Compare(scheme, version, version) is null ? null : true;
    }
}
