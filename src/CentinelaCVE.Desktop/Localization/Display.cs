using System.Globalization;
using CentinelaCVE.Core;

namespace CentinelaCVE.Desktop.Localization;

public static class Display
{
    public static string Severity(Severity s) => L.Get("Severity_" + s);

    public static string Score(double? score) => score?.ToString("0.0", CultureInfo.CurrentCulture) ?? "";

    /// <summary>Never rounds up to 100 %: EPSS is a probability, not a certainty.</summary>
    public static string Epss(double? score) =>
        score is not { } s ? L.Get("Common_NoData")
        : (s < 1 ? Math.Min(Math.Round(s * 100, 1), 99.9) : 100).ToString("0.0", CultureInfo.CurrentCulture) + " %";

    /// <summary>A date given by a publisher, in UTC. Converting it to local time could show the previous day.</summary>
    public static string Date(DateTime? utc) =>
        utc is { } d ? d.ToString("dd/MM/yyyy", CultureInfo.CurrentCulture) : L.Get("Common_NoData");

    public static string DateAndTime(DateTime? utc) =>
        utc is { } d ? DateTime.SpecifyKind(d, DateTimeKind.Utc).ToLocalTime().ToString("dd/MM/yyyy HH:mm", CultureInfo.CurrentCulture) : L.Get("Common_NoData");

    public static string Date(DateOnly? d) => d?.ToString("dd/MM/yyyy", CultureInfo.CurrentCulture) ?? L.Get("Common_NoData");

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
