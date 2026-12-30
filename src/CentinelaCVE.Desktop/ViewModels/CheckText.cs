using CentinelaCVE.Core.Verdicts;
using CentinelaCVE.Desktop.Localization;
using CentinelaCVE.Infrastructure.Checks;

namespace CentinelaCVE.Desktop.ViewModels;

/// <summary>Words a verdict of the engine. The same text on every screen.</summary>
public static class CheckText
{
    /// <summary>For Kali, the one who speaks is Debian.</summary>
    public static bool IsFromDebian(CheckQuery q, Finding f) =>
        q.Platform.Kind == PlatformKind.Kali && f.Reason is not (Reason.PlatformDataMissing or Reason.ModifiedByKali);

    public static string Publisher(CheckQuery q, Finding f) => IsFromDebian(q, f) ? "Debian " + q.Platform.Release : Display.Platform(q.Platform);

    public static string Explain(CheckQuery q, CheckResult r)
    {
        var f = r.Overall;
        return q.Cve is null && f.Verdict == Verdict.NotAffected ? L.Format("Check_AllCovered", r.Items.Count)
            : q.Cve is null && f.Verdict == Verdict.Vulnerable ? L.Format("Check_SomeVulnerable", r.Items.Count(i => i.Finding.Verdict == f.Verdict), r.Items[0].Name)
            : L.Format("Reason_" + f.Reason, q.SourceVersion ?? q.Version ?? "", f.FixedVersion ?? "", Publisher(q, f));
    }

    public static string? Backport(CheckQuery q, CheckResult r) => r.Backport is not { } b ? null
        : b.UpstreamFix is { } fix ? L.Format("Check_Backport", b.Upstream, fix, Publisher(q, r.Overall)) : L.Format("Check_BackportNoFix", b.Upstream, Publisher(q, r.Overall));

    public static string? Source(Finding f) => f.Source is { } s ? $"{Display.Source(s)}, {Display.Date(f.DataDate)}" : null;
}
