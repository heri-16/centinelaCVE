using System.Globalization;
using CentinelaCVE.Core;
using CentinelaCVE.Core.Verdicts;
using CentinelaCVE.Desktop.Controls;
using CentinelaCVE.Infrastructure.Localization;

namespace CentinelaCVE.Desktop.Localization;

public static class Display
{
    public static string Severity(Severity s) => L.Get("Severity_" + s);

    /// <summary>Names a source by its identifier: "kev", "ubuntu:jammy", "osv:PyPI"…</summary>
    public static string Source(string id) => id.Split(':', 2) switch
    {
        ["ubuntu", var release] => L.Format("Source_ubuntu", ReleaseName(PlatformKind.Ubuntu, release)),
        ["debian-packages", var release] => L.Format("Source_debian_packages", ReleaseName(PlatformKind.Debian, release)),
        ["online", var distro] => L.Get(distro == "ubuntu" ? "Source_online_ubuntu" : "Source_online_redhat"),
        ["osv", "Red Hat"] => L.Get("Source_redhat"),
        ["osv", var database] => L.Format("Source_osv", database),
        _ => L.Get("Source_" + id),
    };

    public static string Fixed(string? version, string? pocket) =>
        version is null ? L.Get("Fact_NoFix")
        : pocket is null ? version
        : pocket.StartsWith("esm", StringComparison.Ordinal) ? L.Format("Fact_FixedPro", version) : L.Format("Fact_FixedStream", version, pocket);

    public static string Verdict(Verdict v) => L.Get("Verdict_" + v);

    /// <summary>Missing data is amber, never green or gray: it must not look like good news.</summary>
    public static BadgeKind VerdictKind(Verdict v) => v switch
    {
        Core.Verdicts.Verdict.Vulnerable => BadgeKind.Critical,
        Core.Verdicts.Verdict.NotAffected => BadgeKind.Ok,
        _ => BadgeKind.Medium,
    };

    public static string Platform(Platform p) => p.Kind switch
    {
        PlatformKind.Upstream => L.Get("Platform_Upstream"),
        PlatformKind.Unknown => L.Get("Platform_Unknown"),
        _ => p.Name,
    };

    public static string ReleaseName(PlatformKind kind, string release) =>
        Core.Verdicts.Platform.All.FirstOrDefault(p => p.Kind == kind && p.Release == release)?.Name.Split(' ')[^1] ?? release;

    public static string Score(double? score) => score?.ToString("0.0", CultureInfo.CurrentCulture) ?? "";

    /// <summary>Never rounds up to 100 %: EPSS is a probability, not a certainty.</summary>
    public static string Epss(double? score) =>
        score is not { } s ? L.Get("Common_NoData")
        : L.Format("Format_Percent", (s < 1 ? Math.Min(Math.Round(s * 100, 1), 99.9) : 100).ToString("0.0", CultureInfo.CurrentCulture));

    /// <summary>A date given by a publisher, in UTC. Converting it to local time could show the previous day.</summary>
    public static string Date(DateTime? utc) =>
        utc is { } d ? d.ToString(Languages.DateFormat, CultureInfo.CurrentCulture) : L.Get("Common_NoData");

    public static string DateAndTime(DateTime? utc) =>
        utc is { } d ? DateTime.SpecifyKind(d, DateTimeKind.Utc).ToLocalTime().ToString(Languages.DateFormat + " HH:mm", CultureInfo.CurrentCulture) : L.Get("Common_NoData");

    /// <summary>"hace 2 h" for what is recent, the date for the rest.</summary>
    public static string Ago(DateTime? utc)
    {
        if (utc is not { } d) return L.Get("Common_NoDate");
        // Some publishers give only the day; an hour computed from midnight would be made up.
        if (d.TimeOfDay == TimeSpan.Zero) return Date(utc);
        var age = DateTime.UtcNow - d;
        return age.TotalMinutes < 60 ? L.Get("Ago_Now") : age.TotalHours < 24 ? L.Format("Ago_Hours", (int)age.TotalHours) : Date(utc);
    }

    public static string Date(DateOnly? d) => d?.ToString(Languages.DateFormat, CultureInfo.CurrentCulture) ?? L.Get("Common_NoData");

    public static string Range(string? from, string? before, string? last, AffectedStatus status)
    {
        if (from is null && before is null && last is null) return L.Get(status == AffectedStatus.Unknown ? "Range_Any" : "Range_Whole");
        if (from == "0") from = null;
        if (before == "*") before = null;
        if (last == "*") last = null;
        return (from, before, last) switch
        {
            (null, null, null) => L.Get("Range_All"),
            (null, { } b, _) => L.Format("Range_Before", b),
            (null, _, { } l) => L.Format("Range_UpTo", l),
            ({ } f, { } b, _) => L.Format("Range_FromBefore", f, b),
            ({ } f, _, { } l) when f == l => L.Format("Range_Exact", f),
            ({ } f, _, { } l) => L.Format("Range_FromUpTo", f, l),
            ({ } f, _, _) => L.Format("Range_From", f),
        };
    }
}
