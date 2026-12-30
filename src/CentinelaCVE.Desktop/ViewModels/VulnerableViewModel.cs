using CentinelaCVE.Core;
using CentinelaCVE.Core.Verdicts;
using CentinelaCVE.Desktop.Controls;
using CentinelaCVE.Desktop.Localization;
using CentinelaCVE.Infrastructure;
using CentinelaCVE.Infrastructure.Checks;
using CentinelaCVE.Infrastructure.Sources;
using CentinelaCVE.Infrastructure.Sync;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CentinelaCVE.Desktop.ViewModels;

public sealed record PlatformOption(string Name, Platform Value);
public sealed record FactRow(string Name, string Value);

public sealed class CheckRow(CheckItem item, Action<CveId> open)
{
    public string Name { get; } = item.Name;
    public string? Title { get; } = item.Title;
    public string Verdict { get; } = Display.Verdict(item.Finding.Verdict);
    public BadgeKind VerdictKind { get; } = Display.VerdictKind(item.Finding.Verdict);
    public string? FixedVersion { get; } = item.Finding.FixedVersion is { } v ? L.Format("Check_FixedIn", v) : null;
    public string Severity { get; } = $"{Display.Severity(item.Severity)} {Display.Score(item.Score)}".Trim();
    public BadgeKind SeverityKind { get; } = Badge.For(item.Severity);
    public string Epss { get; } = Display.Epss(item.Epss);
    public string Kev { get; } = L.Get(item.IsKev ? "Common_Yes" : "Common_No");
    public BadgeKind KevKind { get; } = item.IsKev ? BadgeKind.Critical : BadgeKind.Neutral;
    public IRelayCommand OpenCommand { get; } = new RelayCommand(() => open(item.Cve!.Value), () => item.Cve is not null);
}

public sealed partial class VulnerableViewModel(AppServices services, Action<CveId> open) : ObservableObject
{
    private const int FirstRows = 50;
    private CheckQuery? _query;
    private IReadOnlyList<CheckRow> _allRows = [];
    private CancellationTokenSource? _download;

    public IReadOnlyList<PlatformOption> Platforms { get; } = [.. Core.Verdicts.Platform.All.Select(p => new PlatformOption(Display.Platform(p), p))];

    [ObservableProperty] private PlatformOption? _platform;
    [ObservableProperty] private string? _package;
    [ObservableProperty] private string? _version;
    [ObservableProperty] private string? _cve;
    [ObservableProperty] private string? _inputError;

    [ObservableProperty] private bool _isLoading;
    [ObservableProperty] private bool _hasError;
    [ObservableProperty] private bool _isInitial = true;
    [ObservableProperty] private bool _hasResult;
    [ObservableProperty] private string _verdict = "";
    [ObservableProperty] private BadgeKind _verdictKind;
    [ObservableProperty] private string _reason = "";
    [ObservableProperty] private string? _backport;
    [ObservableProperty] private IReadOnlyList<FactRow> _facts = [];
    [ObservableProperty] private IReadOnlyList<CheckRow> _rows = [];
    [ObservableProperty] private string? _counts;
    [ObservableProperty] private string? _showAllText;

    [ObservableProperty] private bool _needsDownload;
    [ObservableProperty] private bool _canAskOnline;
    [ObservableProperty] private string? _downloadText;
    [ObservableProperty] private string? _status;
    [ObservableProperty] private double _progress;
    [ObservableProperty] private bool _isIndeterminate;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(CheckCommand), nameof(DownloadCommand), nameof(AskOnlineCommand))]
    private bool _isDownloading;

    private bool IsFree() => !IsDownloading;

    [RelayCommand(CanExecute = nameof(IsFree))]
    private async Task CheckAsync()
    {
        CveId? cve = null;
        InputError = Platform is null ? L.Get("Check_NeedsPlatform")
            : string.IsNullOrWhiteSpace(Package) ? L.Get("Check_NeedsPackage")
            : null;
        if (InputError is null && !string.IsNullOrWhiteSpace(Cve))
        {
            if (CveId.TryParse(Cve.Trim(), out var id)) cve = id;
            else InputError = L.Get("Check_BadCve");
        }

        if (InputError is not null) return;
        Status = null;
        _query = new CheckQuery(Platform!.Value, Package!.Trim(), string.IsNullOrWhiteSpace(Version) ? null : Version.Trim(), cve);
        await RunAsync(_query);
    }

    /// <summary>Explains a package of the inventory, with the source version its scan already found.</summary>
    public Task ExplainAsync(CheckQuery query)
    {
        if (IsDownloading) return Task.CompletedTask;
        Platform = Platforms.First(p => p.Value == query.Platform);
        (Package, Version, Cve, InputError, Status) = (query.Package, query.Version, null, null, null);
        return RunAsync(_query = query);
    }

    private async Task RunAsync(CheckQuery q)
    {
        IsLoading = true;
        HasError = HasResult = IsInitial = false;
        try
        {
            var result = await Task.Run(() => services.Checker.CheckAsync(q));
            if (_query != q) return;
            Show(q, result);
            HasResult = true;
        }
        catch (Exception) when (_query == q)
        {
            HasError = true;
        }
        finally
        {
            if (_query == q) IsLoading = false;
        }
    }

    private void Show(CheckQuery q, CheckResult r)
    {
        var platform = Display.Platform(q.Platform);
        var f = r.Overall;
        // For Kali, the one who speaks is Debian.
        var fromDebian = q.Platform.Kind == PlatformKind.Kali && f.Reason is not (Core.Verdicts.Reason.PlatformDataMissing or Core.Verdicts.Reason.ModifiedByKali);
        var publisher = fromDebian ? "Debian " + q.Platform.Release : platform;
        Verdict = Display.Verdict(f.Verdict);
        VerdictKind = Display.VerdictKind(f.Verdict);
        Reason = q.Cve is null && f is { Verdict: Core.Verdicts.Verdict.NotAffected } ? L.Format("Check_AllCovered", r.Items.Count)
            : q.Cve is null && f.Verdict == Core.Verdicts.Verdict.Vulnerable ? L.Format("Check_SomeVulnerable", r.Items.Count(i => i.Finding.Verdict == f.Verdict), r.Items[0].Name)
            : L.Format("Reason_" + f.Reason, q.SourceVersion ?? q.Version ?? "", f.FixedVersion ?? "", publisher);
        Backport = r.Backport is not { } b ? null
            : b.UpstreamFix is { } fix ? L.Format("Check_Backport", b.Upstream, fix, publisher) : L.Format("Check_BackportNoFix", b.Upstream, publisher);

        var facts = new List<FactRow>
        {
            new(L.Get("Fact_Query"), string.Join(" · ", new[] { q.Package, q.Version, platform, q.Cve?.ToString() }.Where(s => !string.IsNullOrEmpty(s)))),
        };
        if (r.TrackedAs is { } source) facts.Add(new(L.Get("Fact_TrackedAs"), $"{source} {q.SourceVersion}".Trim()));
        if (fromDebian) facts.Add(new(L.Get("Fact_Base"), L.Format("Fact_KaliBase", publisher)));
        var fixedName = q.Cve is null && r.Items.Count > 0 ? L.Format("Fact_FixedFor", r.Items[0].Name) : L.Get("Fact_Fixed");
        if (f.FixedVersion is { } version && (q.Cve is not null || f.Verdict == Core.Verdicts.Verdict.Vulnerable))
            facts.Add(new(fixedName, f.Pocket is null ? version : f.Pocket.StartsWith("esm", StringComparison.Ordinal) ? L.Format("Fact_FixedPro", version) : L.Format("Fact_FixedStream", version, f.Pocket)));
        else if (f.Verdict == Core.Verdicts.Verdict.Vulnerable) facts.Add(new(fixedName, L.Get("Fact_NoFix")));
        if (f.Source is { } s) facts.Add(new(L.Get("Fact_Source"), $"{Display.Source(s)}, {Display.Date(f.DataDate)}"));
        Facts = facts;

        _allRows = q.Cve is null ? [.. r.Items.Select(i => new CheckRow(i, open))] : [];
        Rows = [.. _allRows.Take(FirstRows)];
        ShowAllText = _allRows.Count > FirstRows ? L.Format("Check_ShowAll", _allRows.Count) : null;
        Counts = _allRows.Count == 0 ? null : L.Format("Check_Counts",
            r.Items.Count(i => i.Finding.Verdict == Core.Verdicts.Verdict.Vulnerable),
            r.Items.Count(i => i.Finding.Verdict == Core.Verdicts.Verdict.InsufficientData),
            r.Items.Count(i => i.Finding.Verdict == Core.Verdicts.Verdict.NotAffected));

        NeedsDownload = r.MissingSources.Count > 0 && q.Platform.NeedsData;
        DownloadText = NeedsDownload ? L.Format("Check_Download", platform) : null;
        CanAskOnline = r.CanAskOnline;
    }

    [RelayCommand]
    private void ShowAll()
    {
        Rows = _allRows;
        ShowAllText = null;
    }

    /// <summary>Downloads only this platform and keeps it in every later sync.</summary>
    [RelayCommand(CanExecute = nameof(IsFree))]
    private Task DownloadAsync() => WorkAsync(async (q, ct) =>
    {
        var progress = new Progress<SyncProgress>(Report);
        var outcome = await Task.Run(() => services.DownloadAsync([q.Platform], progress, ct), ct);
        return outcome switch
        {
            SyncOutcome.Completed => null,
            SyncOutcome.AlreadyRunning => L.Get("Sync_AlreadyRunning"),
            _ => L.Get("Check_DownloadFailed"),
        };
    });

    [RelayCommand(CanExecute = nameof(IsFree))]
    private Task AskOnlineAsync() => WorkAsync(async (q, ct) =>
    {
        Status = L.Get("Check_Asking");
        await Task.Run(() => services.Online.FetchAsync(q.Platform, q.Cve!.Value, ct), ct);
        await Task.Run(() => services.Inventory.EvaluateAsync(announce: true, ct: ct), ct);
        return L.Get("Check_Asked");
    });

    [RelayCommand]
    public void Cancel() => _download?.Cancel();

    private async Task WorkAsync(Func<CheckQuery, CancellationToken, Task<string?>> work)
    {
        if (_query is not { } q) return;
        IsDownloading = IsIndeterminate = true;
        using var cts = _download = new CancellationTokenSource();
        string? message;
        try { message = await work(q, cts.Token); }
        catch (OperationCanceledException) when (cts.IsCancellationRequested) { message = L.Get("Sync_Cancelled"); }
        catch (Exception) { message = L.Get("Check_DownloadFailed"); }
        _download = null;
        IsDownloading = false;
        await RunAsync(q);
        Status = message;
    }

    private void Report(SyncProgress p)
    {
        if (!IsDownloading || p.Stage is SyncStage.Done or SyncStage.Failed) return;
        Status = L.Format("Sync_" + p.Stage, Display.Source(p.Source));
        IsIndeterminate = p.Fraction is null;
        Progress = (p.Fraction ?? 0) * 100;
    }
}
