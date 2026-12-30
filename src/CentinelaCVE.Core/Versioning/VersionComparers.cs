using System.Numerics;
using System.Text.RegularExpressions;

namespace CentinelaCVE.Core.Versioning;

public enum VersionScheme { Unknown, Dpkg, Rpm, SemVer, Pep440, Generic }

public static partial class VersionComparers
{
    /// <summary>Returns the sign of a - b, or null when the versions cannot be compared reliably.</summary>
    public static int? Compare(VersionScheme scheme, string? a, string? b)
    {
        if (string.IsNullOrWhiteSpace(a) || string.IsNullOrWhiteSpace(b) || a.Length > 256 || b.Length > 256) return null;
        a = a.Trim();
        b = b.Trim();
        return scheme switch
        {
            VersionScheme.Dpkg => Dpkg(a, b),
            VersionScheme.Rpm => Rpm(a, b),
            VersionScheme.SemVer => SemVer(a, b),
            VersionScheme.Pep440 => Pep440(a, b),
            VersionScheme.Generic => Generic(a, b),
            _ => null,
        };
    }

    public static VersionScheme SchemeFor(string? versionType) => versionType?.ToLowerInvariant() switch
    {
        "semver" or "npm" or "cargo" or "go" => VersionScheme.SemVer,
        "python" or "pypi" or "pep440" => VersionScheme.Pep440,
        "rpm" => VersionScheme.Rpm,
        "deb" or "dpkg" => VersionScheme.Dpkg,
        null or "" or "custom" => VersionScheme.Generic,
        _ => VersionScheme.Unknown,
    };

    // ---- dpkg: Debian Policy 5.6.12 ----

    private static int? Dpkg(string a, string b)
    {
        if (!TryDpkg(a, out var x) || !TryDpkg(b, out var y)) return null;
        var c = x.Epoch.CompareTo(y.Epoch);
        if (c == 0) c = DpkgPart(x.Upstream, y.Upstream);
        if (c == 0) c = DpkgPart(x.Revision, y.Revision);
        return Math.Sign(c);
    }

    private static bool TryDpkg(string s, out (long Epoch, string Upstream, string Revision) v)
    {
        v = default;
        long epoch = 0;
        var colon = s.IndexOf(':');
        if (colon >= 0)
        {
            if (!long.TryParse(s.AsSpan(0, colon), System.Globalization.NumberStyles.None, null, out epoch)) return false;
            s = s[(colon + 1)..];
        }

        var dash = s.LastIndexOf('-');
        v = (epoch, dash < 0 ? s : s[..dash], dash < 0 ? "" : s[(dash + 1)..]);
        return v.Upstream.Length > 0 && char.IsAsciiDigit(v.Upstream[0])
            && s.All(ch => char.IsAsciiLetterOrDigit(ch) || ".+-~:".Contains(ch));
    }

    private static int DpkgPart(string a, string b)
    {
        int i = 0, j = 0;
        while (i < a.Length || j < b.Length)
        {
            while ((i < a.Length && !char.IsAsciiDigit(a[i])) || (j < b.Length && !char.IsAsciiDigit(b[j])))
            {
                int x = Order(a, i), y = Order(b, j);
                if (x != y) return x - y;
                i++;
                j++;
            }

            var c = CompareDigits(TakeDigits(a, ref i), TakeDigits(b, ref j));
            if (c != 0) return c;
        }

        return 0;

        static int Order(string s, int k) =>
            k >= s.Length || char.IsAsciiDigit(s[k]) ? 0
            : s[k] == '~' ? -1
            : char.IsAsciiLetter(s[k]) ? s[k]
            : s[k] + 256;
    }

    private static ReadOnlySpan<char> TakeDigits(string s, ref int i)
    {
        var start = i;
        while (i < s.Length && char.IsAsciiDigit(s[i])) i++;
        return s.AsSpan(start, i - start);
    }

    private static int CompareDigits(ReadOnlySpan<char> a, ReadOnlySpan<char> b)
    {
        a = a.TrimStart('0');
        b = b.TrimStart('0');
        return a.Length != b.Length ? a.Length - b.Length : a.SequenceCompareTo(b);
    }

    // ---- rpm: rpmvercmp over epoch:version-release ----

    private static int? Rpm(string a, string b)
    {
        if (!TryRpm(a, out var x) || !TryRpm(b, out var y)) return null;
        var c = x.Epoch.CompareTo(y.Epoch);
        if (c == 0) c = RpmPart(x.Version, y.Version);
        // As rpm does, a missing release matches any release.
        if (c == 0 && x.Release.Length > 0 && y.Release.Length > 0) c = RpmPart(x.Release, y.Release);
        return Math.Sign(c);
    }

    private static bool TryRpm(string s, out (long Epoch, string Version, string Release) v)
    {
        v = default;
        long epoch = 0;
        var colon = s.IndexOf(':');
        if (colon >= 0)
        {
            if (!long.TryParse(s.AsSpan(0, colon), System.Globalization.NumberStyles.None, null, out epoch)) return false;
            s = s[(colon + 1)..];
        }

        var dash = s.LastIndexOf('-');
        v = (epoch, dash < 0 ? s : s[..dash], dash < 0 ? "" : s[(dash + 1)..]);
        return v.Version.Any(char.IsAsciiLetterOrDigit) && !s.Any(char.IsWhiteSpace);
    }

    private static int RpmPart(string a, string b)
    {
        if (a == b) return 0;
        int i = 0, j = 0;
        while (i < a.Length || j < b.Length)
        {
            while (i < a.Length && !IsRpmChar(a[i])) i++;
            while (j < b.Length && !IsRpmChar(b[j])) j++;

            char ca = i < a.Length ? a[i] : '\0', cb = j < b.Length ? b[j] : '\0';
            if (ca == '~' || cb == '~')
            {
                if (ca != '~') return 1;
                if (cb != '~') return -1;
                i++;
                j++;
                continue;
            }

            if (ca == '^' || cb == '^')
            {
                if (ca == '\0') return -1;
                if (cb == '\0') return 1;
                if (ca != '^') return 1;
                if (cb != '^') return -1;
                i++;
                j++;
                continue;
            }

            if (ca == '\0' || cb == '\0') break;

            var numeric = char.IsAsciiDigit(ca);
            int si = i, sj = j;
            Func<char, bool> same = numeric ? char.IsAsciiDigit : char.IsAsciiLetter;
            while (i < a.Length && same(a[i])) i++;
            while (j < b.Length && same(b[j])) j++;
            if (j == sj) return numeric ? 1 : -1;

            var c = numeric
                ? CompareDigits(a.AsSpan(si, i - si), b.AsSpan(sj, j - sj))
                : a.AsSpan(si, i - si).SequenceCompareTo(b.AsSpan(sj, j - sj));
            if (c != 0) return c;
        }

        return (i < a.Length).CompareTo(j < b.Length);

        static bool IsRpmChar(char c) => char.IsAsciiLetterOrDigit(c) || c is '~' or '^';
    }

    // ---- SemVer 2.0 ----

    [GeneratedRegex(@"^[vV]?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$", RegexOptions.CultureInvariant, 250)]
    private static partial Regex SemVerPattern();

    private static int? SemVer(string a, string b)
    {
        Match x = SemVerPattern().Match(a), y = SemVerPattern().Match(b);
        if (!x.Success || !y.Success) return null;
        for (var g = 1; g <= 3; g++)
        {
            var c = CompareDigits(x.Groups[g].ValueSpan, y.Groups[g].ValueSpan);
            if (c != 0) return Math.Sign(c);
        }

        string p = x.Groups[4].Value, q = y.Groups[4].Value;
        if (p.Length == 0 || q.Length == 0) return (p.Length == 0).CompareTo(q.Length == 0);
        string[] ps = p.Split('.'), qs = q.Split('.');
        for (var k = 0; k < Math.Min(ps.Length, qs.Length); k++)
        {
            bool pn = ps[k].All(char.IsAsciiDigit), qn = qs[k].All(char.IsAsciiDigit);
            var c = pn && qn ? CompareDigits(ps[k], qs[k]) : pn != qn ? (pn ? -1 : 1) : string.CompareOrdinal(ps[k], qs[k]);
            if (c != 0) return Math.Sign(c);
        }

        return Math.Sign(ps.Length - qs.Length);
    }

    // ---- PEP 440 ----

    [GeneratedRegex(@"^v?(?:(?<e>\d+)!)?(?<r>\d+(?:\.\d+)*)(?:[-_.]?(?<pl>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?<pn>\d*))?(?:-(?<post1>\d+)|[-_.]?(?<post>post|rev|r)[-_.]?(?<postn>\d*))?(?:[-_.]?(?<dev>dev)[-_.]?(?<devn>\d*))?(?:\+(?<l>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 250)]
    private static partial Regex Pep440Pattern();

    private static int? Pep440(string a, string b)
    {
        Match x = Pep440Pattern().Match(a), y = Pep440Pattern().Match(b);
        if (!x.Success || !y.Success) return null;
        var c = Num(x, "e").CompareTo(Num(y, "e"));
        if (c == 0) c = Release(x.Groups["r"].Value, y.Groups["r"].Value);
        if (c == 0) c = Pre(x).CompareTo(Pre(y));
        if (c == 0) c = Post(x).CompareTo(Post(y));
        if (c == 0) c = Dev(x).CompareTo(Dev(y));
        if (c == 0) c = Local(x.Groups["l"].Value, y.Groups["l"].Value);
        return Math.Sign(c);

        static BigInteger Num(Match m, string g) => m.Groups[g].Length > 0 ? BigInteger.Parse(m.Groups[g].ValueSpan) : 0;
        static (int, BigInteger) Pre(Match m)
        {
            var label = m.Groups["pl"].Value.ToLowerInvariant();
            if (label.Length > 0) return (label[0] == 'a' ? 1 : label[0] == 'b' ? 2 : 3, Num(m, "pn"));
            // "1.0.dev1" sorts before every pre-release of 1.0.
            var devOnly = m.Groups["dev"].Success && !m.Groups["post"].Success && !m.Groups["post1"].Success;
            return (devOnly ? 0 : 4, 0);
        }
        static BigInteger Post(Match m) => m.Groups["post1"].Success ? Num(m, "post1") : m.Groups["post"].Success ? Num(m, "postn") : -1;
        static (int, BigInteger) Dev(Match m) => m.Groups["dev"].Success ? (0, Num(m, "devn")) : (1, 0);
        static int Release(string r, string s)
        {
            string[] p = r.Split('.'), q = s.Split('.');
            for (var k = 0; k < Math.Max(p.Length, q.Length); k++)
            {
                var d = CompareDigits(k < p.Length ? p[k] : "", k < q.Length ? q[k] : "");
                if (d != 0) return d;
            }
            return 0;
        }
        static int Local(string l, string m)
        {
            if (l.Length == 0 || m.Length == 0) return l.Length.CompareTo(m.Length);
            string[] p = l.ToLowerInvariant().Split('.', '-', '_'), q = m.ToLowerInvariant().Split('.', '-', '_');
            for (var k = 0; k < Math.Min(p.Length, q.Length); k++)
            {
                bool pn = p[k].All(char.IsAsciiDigit), qn = q[k].All(char.IsAsciiDigit);
                var d = pn && qn ? CompareDigits(p[k], q[k]) : pn != qn ? (pn ? 1 : -1) : string.CompareOrdinal(p[k], q[k]);
                if (d != 0) return d;
            }
            return p.Length - q.Length;
        }
    }

    // ---- Generic: only unambiguous dotted numbers, with an optional letter suffix ----

    [GeneratedRegex(@"^[vV]?(\d+(?:\.\d+)*)(?:([a-zA-Z]+)(\d*))?$", RegexOptions.CultureInvariant, 250)]
    private static partial Regex GenericPattern();

    private static int? Generic(string a, string b)
    {
        Match x = GenericPattern().Match(a), y = GenericPattern().Match(b);
        if (!x.Success || !y.Success) return null;
        string[] p = x.Groups[1].Value.Split('.'), q = y.Groups[1].Value.Split('.');
        for (var k = 0; k < Math.Max(p.Length, q.Length); k++)
        {
            var c = CompareDigits(k < p.Length ? p[k] : "", k < q.Length ? q[k] : "");
            if (c != 0) return Math.Sign(c);
        }

        string s = x.Groups[2].Value.ToLowerInvariant(), t = y.Groups[2].Value.ToLowerInvariant();
        if (s == t) return Math.Sign(CompareDigits(x.Groups[3].ValueSpan, y.Groups[3].ValueSpan));
        // "9.6p1" follows "9.6" and "1.0.2k" follows "1.0.2"; "1.0rc1" does not, so anything else is ambiguous.
        if (t.Length == 0 && IsPatch(x)) return 1;
        if (s.Length == 0 && IsPatch(y)) return -1;
        if (s.Length == 1 && t.Length == 1 && x.Groups[3].Length == 0 && y.Groups[3].Length == 0) return Math.Sign(s[0] - t[0]);
        return null;

        static bool IsPatch(Match m)
        {
            var suffix = m.Groups[2].Value.ToLowerInvariant();
            return suffix == "p" || (suffix.Length == 1 && m.Groups[3].Length == 0);
        }
    }
}
