using System.Diagnostics.CodeAnalysis;
using System.Globalization;

namespace CentinelaCVE.Core;

/// <summary>A validated CVE identifier. <see cref="Key"/> is a compact, sortable integer used by the database.</summary>
public readonly record struct CveId(int Year, long Number)
{
    private const long Factor = 10_000_000_000;

    public long Key => Year * Factor + Number;

    public static CveId FromKey(long key) => new((int)(key / Factor), key % Factor);

    public static bool TryParse([NotNullWhen(true)] string? text, out CveId id)
    {
        id = default;
        var parts = text?.Trim().Split('-');
        if (parts is not { Length: 3 } || !parts[0].Equals("CVE", StringComparison.OrdinalIgnoreCase)
            || parts[1].Length != 4 || parts[2].Length is < 4 or > 9
            || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var year)
            || !long.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var number)
            || year < 1999)
        {
            return false;
        }

        id = new CveId(year, number);
        return true;
    }

    public override string ToString() => string.Create(CultureInfo.InvariantCulture, $"CVE-{Year:D4}-{Number:D4}");
}
