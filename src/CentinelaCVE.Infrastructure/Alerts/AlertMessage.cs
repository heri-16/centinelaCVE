using CentinelaCVE.Core;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Localization;

namespace CentinelaCVE.Infrastructure.Alerts;

public sealed record AlertMessage(string Title, string Body)
{
    /// <summary>Groups pending alerts in a single message.</summary>
    /// <param name="details">Whether it may name computers, packages and versions. Outside this computer, only if the user allowed it.</param>
    public static AlertMessage Build(IReadOnlyList<Alert> alerts, bool details, int maxLines)
    {
        var flaws = alerts.Where(a => a.Kind == AlertKind.Vulnerability)
            .OrderByDescending(a => a.IsKev).ThenByDescending(a => a.Severity).ThenByDescending(a => a.CreatedAt).ToList();
        var lines = flaws.Select(a => Describe(a, details)).Distinct()
            .Concat(alerts.Where(a => a.Kind == AlertKind.Source).Select(a => Messages.Format("Alert_Source", SourceNames.Get(a.Name), Date(a.DataDate)))).ToList();
        var count = flaws.Select(a => a.Name).Distinct().Count();
        var title = count switch
        {
            0 => Messages.Get("Alert_TitleSource"),
            1 => Messages.Get("Alert_TitleOne"),
            _ => Messages.Format("Alert_TitleMany", count),
        };
        var body = string.Join('\n', lines.Take(maxLines));
        if (lines.Count > maxLines) body += "\n" + Messages.Format("Alert_More", lines.Count - maxLines);
        return new(title, body);
    }

    private static string Describe(Alert a, bool details)
    {
        var parts = new List<string> { a.Name, a.IsKev ? Messages.Get("Alert_Kev") : Messages.Get(a.Severity == Severity.Critical ? "Alert_Critical" : "Alert_High") };
        if (details)
        {
            parts.Add(Messages.Format("Alert_Where", a.Package ?? "", a.AssetName ?? ""));
            parts.Add(a.FixedVersion is { } v ? Messages.Format("Alert_Fixed", v) : Messages.Get("Alert_NoFix"));
        }

        return string.Join(" · ", parts);
    }

    private static string Date(DateTime? d) => d?.ToString(Languages.DateFormat, System.Globalization.CultureInfo.InvariantCulture) ?? "?";
}
