using CentinelaCVE.Desktop.Localization;
using CentinelaCVE.Infrastructure;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.News;
using CentinelaCVE.Infrastructure.Sources;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CentinelaCVE.Desktop.ViewModels;

public sealed record HeadlineRow(string Title, string Info, string Url);

public sealed partial class FeedRow(NewsFeed feed, Func<bool, Task> enable, Func<Task> remove) : ObservableObject
{
    [ObservableProperty] private bool _isEnabled = feed.IsEnabled;

    public string Title { get; } = feed.Title;
    public string Url { get; } = feed.Url;
    public string? Error { get; } = feed is { IsEnabled: true, LastError: not SyncErrorKind.None }
        ? L.Format("News_FeedFailed", L.Get("Error_" + feed.LastError), Display.DateAndTime(feed.LastSuccessAt)) : null;
    public bool IsCustom { get; } = feed.IsCustom;
    public IAsyncRelayCommand RemoveCommand { get; } = new AsyncRelayCommand(remove);

    partial void OnIsEnabledChanged(bool value) => _ = enable(value);
}

public sealed partial class NewsViewModel(AppServices services) : ObservableObject
{
    private const int Limit = 40;

    [ObservableProperty] private IReadOnlyList<HeadlineRow> _rows = [];
    [ObservableProperty] private IReadOnlyList<FeedRow> _feeds = [];
    [ObservableProperty] private bool _isEmpty;
    [ObservableProperty] private bool _isManaging;
    [ObservableProperty] private string? _newUrl;
    [ObservableProperty] private string? _status;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(RefreshCommand), nameof(AddCommand))]
    private bool _isBusy;

    /// <summary>Shows what is stored at once and then looks for newer headlines, if it is time.</summary>
    public async Task OpenAsync()
    {
        await LoadAsync();
        if (IsBusy) return;
        await RunAsync(() => services.News.RefreshIfDueAsync());
    }

    public async Task LoadAsync()
    {
        try
        {
            var (feeds, news) = await Task.Run(async () => (await services.News.GetFeedsAsync(), await services.News.GetAsync(Limit)));
            Feeds = [.. feeds.Select(f => new FeedRow(f, on => EnableAsync(f.Id, on), () => ChangeAsync(() => services.News.RemoveAsync(f.Id))))];
            Rows = [.. news.Select(n => new HeadlineRow(n.Title, $"{n.Feed} · {Display.Ago(n.PublishedAt)}", n.Url))];
            IsEmpty = Rows.Count == 0;
        }
        catch (Exception)
        {
            Status = L.Get("News_Error");
        }
    }

    private bool IsFree() => !IsBusy;

    [RelayCommand(CanExecute = nameof(IsFree))]
    private Task RefreshAsync() => RunAsync(() => services.News.RefreshAsync(TimeSpan.Zero));

    [RelayCommand]
    private void Manage() => IsManaging = !IsManaging;

    [RelayCommand(CanExecute = nameof(IsFree))]
    private async Task AddAsync()
    {
        var url = NewUrl?.Trim();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var address) || address.Scheme != Uri.UriSchemeHttps || address.UserInfo.Length > 0)
        {
            Status = L.Get("News_BadUrl");
            return;
        }

        await RunAsync(async () => { await services.News.AddAsync(address.AbsoluteUri); });
        if (Status is null) NewUrl = null;
    }

    private async Task EnableAsync(long id, bool enabled)
    {
        await ChangeAsync(() => services.News.EnableAsync(id, enabled));
        if (enabled && !IsBusy) await RunAsync(() => services.News.RefreshIfDueAsync());
    }

    private async Task ChangeAsync(Func<Task> work)
    {
        try { await Task.Run(work); }
        catch (Exception) { Status = L.Get("News_Error"); }
        await LoadAsync();
    }

    private async Task RunAsync(Func<Task> work)
    {
        IsBusy = true;
        Status = null;
        try { await Task.Run(work); }
        catch (Exception e)
        {
            Status = L.Get(e is InvalidDataException ? "News_NotFeed" : "News_NoConnection");
        }
        finally
        {
            IsBusy = false;
        }

        await LoadAsync();
    }
}
