using CentinelaCVE.Core;
using CentinelaCVE.Core.Verdicts;
using CentinelaCVE.Desktop.Controls;
using CentinelaCVE.Desktop.Localization;
using CentinelaCVE.Infrastructure;
using CentinelaCVE.Infrastructure.Checks;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Queries;
using CentinelaCVE.Infrastructure.Sources;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CentinelaCVE.Desktop.ViewModels;

public sealed record RangeRow(string Product, string Versions, string State, BadgeKind Kind);
public sealed record MetricRow(string Name, string Value, string Source);
public sealed record LinkRow(string Text, string? Note, string Url);

public sealed partial class DetailViewModel(CatalogQueries queries, NvdLookup nvd, CveId id, Action back) : ObservableObject
{
    private const int FirstRows = 60;
    private IReadOnlyList<RangeRow> _allRanges = [];

    [ObservableProperty] private bool _isLoading = true;
    [ObservableProperty] private string? _message;
    [ObservableProperty] private bool _isLoaded;
    [ObservableProperty] private string? _title;
    [ObservableProperty] private string _dates = "";
    [ObservableProperty] private string _summary = "";
    [ObservableProperty] private bool _isRejected;
    [ObservableProperty] private bool _isKev;
    [ObservableProperty] private bool _hasExploit;
    [ObservableProperty] private string _severity = "";
    [ObservableProperty] private BadgeKind _severityKind;
    [ObservableProperty] private string? _kevAction;
    [ObservableProperty] private IReadOnlyList<RangeRow> _ranges = [];
    [ObservableProperty] private bool _hasNoRanges;
    [ObservableProperty] private IReadOnlyList<RangeRow> _distros = [];
    [ObservableProperty] private IReadOnlyList<LinkRow> _advisories = [];
    [ObservableProperty] private string? _showAllText;
    [ObservableProperty] private IReadOnlyList<MetricRow> _metrics = [];
    [ObservableProperty] private IReadOnlyList<LinkRow> _exploits = [];
    [ObservableProperty] private IReadOnlyList<LinkRow> _references = [];

    [ObservableProperty] private IReadOnlyList<MetricRow> _nvd = [];
    [ObservableProperty] private string? _nvdStatus;
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(FetchNvdCommand))]
    private bool _isFetching;

    public string Id { get; } = id.ToString();
    public string RecordUrl => "https://www.cve.org/CVERecord?id=" + Id;

    [RelayCommand]
    private void Back() => back();

    [RelayCommand]
    private void ShowAll()
    {
        Ranges = _allRanges;
        ShowAllText = null;
    }

    private bool CanFetch() => !IsFetching;

    [RelayCommand(CanExecute = nameof(CanFetch))]
    private async Task FetchNvdAsync()
    {
        IsFetching = true;
        NvdStatus = L.Get("Nvd_Loading");
        try
        {
            await Task.Run(() => nvd.FetchAsync(id));
            NvdStatus = null;
            if (await Task.Run(() => queries.GetDetailAsync(id)) is { Nvd: { } record }) Nvd = Rows(record);
        }
        catch (Exception e)
        {
            NvdStatus = L.Get(e switch
            {
                RateLimitedException => "Nvd_Limited",
                InvalidKeyException => "Nvd_BadKey",
                KeyNotFoundException => "Nvd_Missing",
                HttpRequestException or TaskCanceledException => "Nvd_Network",
                _ => "Nvd_Error",
            });
        }
        finally
        {
            IsFetching = false;
        }
    }

    /// <summary>What NVD lacks is said as such, never left out.</summary>
    private static IReadOnlyList<MetricRow> Rows(NvdRecord n)
    {
        var none = L.Get("Nvd_NotPublished");
        var date = $"NVD, {Display.Date(n.UpdatedAt)}";
        return
        [
            new(L.Get("Nvd_Status"), n.Status.Length > 0 ? n.Status : none, date),
            new("CVSS", n.Score is null ? none : $"{Display.Score(n.Score)} · {n.Vector}".TrimEnd(' ', '·'), n.CvssSource ?? date),
            new("CWE", n.Weaknesses.Length > 0 ? n.Weaknesses.Replace("\n", ", ") : none, date),
            new("CPE", n.Cpes.Length > 0 ? n.Cpes : none, date),
        ];
    }

    public async Task LoadAsync()
    {
        try
        {
            var detail = await Task.Run(() => queries.GetDetailAsync(id));
            if (detail is null) Message = L.Get("Detail_Missing");
            else Show(detail);
        }
        catch (Exception)
        {
            Message = L.Get("Detail_Error");
        }
        finally
        {
            IsLoading = false;
        }
    }

    private void Show(CveDetail d)
    {
        Title = d.Cve.Title;
        Dates = L.Format("Detail_Dates", Display.Date(d.Cve.PublishedAt), Display.Date(d.Cve.UpdatedAt));
        Summary = d.Cve.Description;
        IsRejected = d.Cve.IsRejected;
        IsKev = d.Kev is not null;
        HasExploit = d.Cve.HasExploitReference || d.Exploits.Count > 0;
        Severity = $"{Display.Severity(d.Cve.Severity)} {Display.Score(d.Cve.BaseScore)}".Trim();
        SeverityKind = Badge.For(d.Cve.Severity);
        KevAction = d.Kev?.RequiredAction;

        _allRanges = [.. d.Ranges.Select(r => new RangeRow(
            ProductName(r.Vendor, r.Product, r.Package),
            Display.Range(r.Introduced, r.Fixed, r.LastAffected, r.Status),
            L.Get("Status_" + r.Status),
            r.Status switch { AffectedStatus.Affected => BadgeKind.Critical, AffectedStatus.Unaffected => BadgeKind.Ok, _ => BadgeKind.Medium }))];
        HasNoRanges = _allRanges.Count == 0;
        Ranges = [.. _allRanges.Take(FirstRows)];
        ShowAllText = _allRanges.Count > FirstRows ? L.Format("Detail_ShowAll", _allRanges.Count) : null;

        Distros = [.. d.Distros.Select(s => new RangeRow(
            $"{DistroName(s.Distro, s.Release)} · {s.Package}",
            s.FixedVersion is null ? "" : s.Pocket?.StartsWith("esm", StringComparison.Ordinal) == true ? L.Format("Fact_FixedPro", s.FixedVersion) : s.FixedVersion,
            L.Get("Statement_" + s.Status),
            s.Status switch { StatementKind.Affected => BadgeKind.Critical, StatementKind.FixedIn or StatementKind.NotAffected => BadgeKind.Ok, _ => BadgeKind.Medium }))];
        Advisories = [.. d.Advisories.Select(a => new LinkRow(a.Title is null ? a.Name : $"{a.Name} · {a.Title}",
            $"{Display.Source("osv:" + a.Database)} · {Display.Date(a.PublishedAt)}", "https://osv.dev/vulnerability/" + Uri.EscapeDataString(a.Name)))];

        var metrics = d.Scores.Select(s => new MetricRow("CVSS " + s.Version, $"{Display.Score(s.Score)} · {s.Vector}".TrimEnd(' ', '·'),
            $"{s.Source}, {Display.Date(d.Cve.UpdatedAt)}")).ToList();
        if (metrics.Count == 0) metrics.Add(new("CVSS", L.Get("Detail_NoScore"), Source(SourceIds.CveList)));
        metrics.Add(new("EPSS", d.Epss is { } e ? L.Format("Detail_Percentile", Display.Epss(e.Score), Display.Epss(e.Percentile)) : L.Get("Common_NoData"), Source(SourceIds.Epss)));
        metrics.Add(new("KEV", Kev(), Source(SourceIds.Kev)));
        Metrics = metrics;

        if (d.Nvd is not null) Nvd = Rows(d.Nvd);
        Exploits = [.. d.Exploits.Select(x => new LinkRow(x.Title, $"Exploit-DB · {Display.Date(x.PublishedAt)}", $"https://www.exploit-db.com/exploits/{x.ExploitDbId}"))];
        References = [.. d.References.Select(r => new LinkRow(r.Url, r.IsExploit ? $"{r.Source} · {L.Get("Detail_ExploitBadge")}" : r.Source, r.Url))];
        IsLoaded = true;

        string Source(string source) => $"{Display.Source(source)}, {Display.Date(d.Sources.GetValueOrDefault(source)?.DataDate)}";

        string Kev()
        {
            // Without a downloaded catalog, absence proves nothing.
            if (d.Kev is not { } k) return L.Get(d.Sources.GetValueOrDefault(SourceIds.Kev)?.LastSuccessAt is null ? "Common_NoData" : "Detail_KevNot");
            var parts = new List<string> { L.Format("Detail_KevListed", Display.Date(k.DateAdded)) };
            if (k.DueDate is { } due) parts.Add(L.Format("Detail_KevDue", Display.Date(due)));
            if (k.KnownRansomware) parts.Add(L.Get("Detail_KevRansomware"));
            return string.Join(" · ", parts);
        }
    }

    private static string DistroName(string distro, string release) => distro switch
    {
        "ubuntu" => "Ubuntu " + Display.ReleaseName(PlatformKind.Ubuntu, release),
        "debian" => "Debian " + Display.ReleaseName(PlatformKind.Debian, release),
        _ => "RHEL " + release,
    };

    private static string ProductName(string? vendor, string? product, string? package)
    {
        var name = product is null ? package ?? vendor! : vendor is null || product.StartsWith(vendor, StringComparison.OrdinalIgnoreCase) ? product : $"{vendor} {product}";
        return package is null || product is null ? name : $"{name} · {package}";
    }
}
