using CentinelaCVE.Core;
using CentinelaCVE.Core.Versioning;
using CentinelaCVE.Desktop.Controls;
using CentinelaCVE.Desktop.Localization;
using CentinelaCVE.Infrastructure;
using CentinelaCVE.Infrastructure.Queries;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CentinelaCVE.Desktop.ViewModels;

public sealed record SeverityOption(string Name, Severity? Value);

public sealed class SearchRow(SearchHit hit, Action<CveId> open)
{
    public string Id { get; } = hit.Id.ToString();
    public string Title { get; } = hit.Title ?? hit.Summary;
    public string? Summary { get; } = hit.Title is null ? null : hit.Summary;
    public string Severity { get; } = Display.Severity(hit.Severity);
    public BadgeKind SeverityKind { get; } = Badge.For(hit.Severity);
    public string Score { get; } = Display.Score(hit.Score);
    public string Epss { get; } = Display.Epss(hit.Epss);
    public string Kev { get; } = L.Get(hit.IsKev ? "Common_Yes" : "Common_No");
    public BadgeKind KevKind { get; } = hit.IsKev ? BadgeKind.Critical : BadgeKind.Neutral;
    public string Exploit { get; } = L.Get(hit.HasExploit ? "Common_Public" : "Common_No");
    public BadgeKind ExploitKind { get; } = hit.HasExploit ? BadgeKind.High : BadgeKind.Neutral;
    public string? Match { get; } = hit.VersionMatch is { } m ? L.Get("Match_" + m) : null;
    public BadgeKind MatchKind { get; } = hit.VersionMatch == RangeMatch.Affected ? BadgeKind.Critical : BadgeKind.Medium;
    public IRelayCommand OpenCommand { get; } = new RelayCommand(() => open(hit.Id));
}

public sealed partial class SearchViewModel(CatalogQueries queries, Action<CveId> open) : ObservableObject
{
    private CancellationTokenSource? _current;
    private SearchRequest _request = new();

    [ObservableProperty] private string? _text;
    [ObservableProperty] private string? _version;
    [ObservableProperty] private SeverityOption _severity = All;
    [ObservableProperty] private bool _onlyExploit;
    [ObservableProperty] private bool _onlyKev;

    [ObservableProperty] private IReadOnlyList<SearchRow> _rows = [];
    [ObservableProperty] private bool _isLoading;
    [ObservableProperty] private bool _isEmpty;
    [ObservableProperty] private bool _hasNoData;
    [ObservableProperty] private bool _hasError;
    [ObservableProperty] private bool _showsVersion;
    [ObservableProperty] private bool _isTruncated;
    [ObservableProperty] private bool _needsProduct;
    [ObservableProperty] private string _pageText = "";
    [ObservableProperty, NotifyCanExecuteChangedFor(nameof(NextCommand))] private bool _hasMore;
    [ObservableProperty, NotifyCanExecuteChangedFor(nameof(PreviousCommand))] private bool _hasPrevious;

    private static readonly SeverityOption All = new(L.Get("Severity_All"), null);

    public IReadOnlyList<SeverityOption> Severities { get; } =
        [All, .. new[] { Core.Severity.Critical, Core.Severity.High, Core.Severity.Medium, Core.Severity.Low, Core.Severity.Unknown }.Select(s => new SeverityOption(Display.Severity(s), s))];

    public Task EnsureLoadedAsync() => Rows.Count == 0 && !IsLoading ? RunAsync(_request) : Task.CompletedTask;

    [RelayCommand(AllowConcurrentExecutions = true)]
    private Task SearchAsync() => RunAsync(new SearchRequest(Text, Version, Severity.Value, OnlyExploit, OnlyKev));

    [RelayCommand]
    private Task ClearAsync()
    {
        Text = Version = null;
        Severity = All;
        OnlyExploit = OnlyKev = false;
        return RunAsync(new SearchRequest());
    }

    [RelayCommand(CanExecute = nameof(HasMore))]
    private Task NextAsync() => RunAsync(_request with { Page = _request.Page + 1 });

    [RelayCommand(CanExecute = nameof(HasPrevious))]
    private Task PreviousAsync() => RunAsync(_request with { Page = _request.Page - 1 });

    [RelayCommand]
    private Task RetryAsync() => RunAsync(_request);

    private async Task RunAsync(SearchRequest request)
    {
        if (_current is { } previous) await previous.CancelAsync();
        using var cts = new CancellationTokenSource();
        _current = cts;
        _request = request;
        IsLoading = true;
        HasError = IsEmpty = HasNoData = false;
        try
        {
            var result = await Task.Run(() => queries.SearchAsync(request, cts.Token), cts.Token);
            var noData = result.Hits.Count == 0 && (await Task.Run(() => queries.GetSummaryAsync(cts.Token), cts.Token)).Cves == 0;
            if (_current != cts) return;
            NeedsProduct = !string.IsNullOrWhiteSpace(request.Version) && string.IsNullOrWhiteSpace(request.Text);
            ShowsVersion = !string.IsNullOrWhiteSpace(request.Version) && !NeedsProduct;
            Rows = [.. result.Hits.Select(h => new SearchRow(h, open))];
            HasMore = result.HasMore;
            HasPrevious = request.Page > 0;
            IsTruncated = result.Truncated;
            PageText = L.Format("Search_Page", request.Page + 1);
            HasNoData = noData;
            IsEmpty = Rows.Count == 0 && !noData;
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception) when (_current == cts)
        {
            Rows = [];
            HasMore = HasPrevious = false;
            HasError = true;
        }
        finally
        {
            if (_current == cts)
            {
                _current = null;
                IsLoading = false;
            }
        }
    }
}
