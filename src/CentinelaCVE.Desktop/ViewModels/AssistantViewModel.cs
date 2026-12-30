using System.Collections.ObjectModel;
using System.Globalization;
using CentinelaCVE.Core;
using CentinelaCVE.Core.Verdicts;
using CentinelaCVE.Desktop.Controls;
using CentinelaCVE.Desktop.Localization;
using CentinelaCVE.Infrastructure;
using CentinelaCVE.Infrastructure.Assistant;
using CentinelaCVE.Infrastructure.Checks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CentinelaCVE.Desktop.ViewModels;

public abstract class ChatEntry : ObservableObject;

public sealed class QuestionEntry(string text) : ChatEntry
{
    public string Text { get; } = text;
}

public sealed class NoteEntry(string text) : ChatEntry
{
    public string Text { get; } = text;
}

/// <summary>What was understood, so the user can see on what data the verdict was given and correct it.</summary>
public sealed class UnderstoodEntry(string text, string? guessed, IRelayCommand fix) : ChatEntry
{
    public string Text { get; } = text;
    public string? Guessed { get; } = guessed;
    public IRelayCommand FixCommand { get; } = fix;
}

/// <summary>The part of the engine first; the words of the model below, apart and labelled.</summary>
public sealed partial class AnswerEntry : ChatEntry
{
    [ObservableProperty] private string? _explanation;
    [ObservableProperty] private string _explanationNote = L.Get("Assistant_Writing");

    public string? Verdict { get; init; }
    public BadgeKind VerdictKind { get; init; }
    public string? Origin { get; init; }
    public string Reason { get; init; } = "";
    public string? CveName { get; init; }
    public IRelayCommand? OpenCommand { get; init; }
}

public sealed partial class AssistantViewModel(AppServices services, Action<CheckQuery> check, Action<Interpretation> fix, Action<CveId> open, Action openSettings) : ObservableObject
{
    /// <summary>Earlier messages that still lack something, so "Ubuntu 22.04" can complete the previous question.</summary>
    private readonly List<string> _pending = [];
    private CancellationTokenSource? _cts;

    public ObservableCollection<ChatEntry> Entries { get; } = [];

    [ObservableProperty] private string? _text;
    [ObservableProperty] private bool _isOff;
    [ObservableProperty] private bool _isOn;
    [ObservableProperty] private string _note = "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SendCommand), nameof(ClearCommand))]
    private bool _isBusy;

    public async Task LoadAsync()
    {
        try
        {
            var options = await Task.Run(() => AssistantOptions.LoadAsync(services.Settings));
            IsOn = options.Provider != AssistantProvider.None;
            Note = L.Get(options.Provider == AssistantProvider.Ollama ? "Assistant_NoteOllama" : "Assistant_NoteClaude");
        }
        catch (Exception) { IsOn = false; }
        IsOff = !IsOn;
    }

    [RelayCommand]
    private void OpenSettings() => openSettings();

    private bool IsFree() => !IsBusy;

    [RelayCommand(CanExecute = nameof(IsFree))]
    private void Clear()
    {
        Entries.Clear();
        _pending.Clear();
    }

    [RelayCommand]
    public void Cancel() => _cts?.Cancel();

    [RelayCommand(CanExecute = nameof(IsFree))]
    private async Task SendAsync()
    {
        if (Text?.Trim() is not { Length: > 0 } question) return;
        Text = null;
        Entries.Add(new QuestionEntry(question));
        _pending.Add(question);
        while (_pending.Count > 1 && (_pending.Count > 4 || _pending.Sum(p => p.Length + 1) > AssistantService.MaxText * 2)) _pending.RemoveAt(0);
        IsBusy = true;
        using var cts = _cts = new CancellationTokenSource();
        try
        {
            var all = string.Join('\n', _pending);
            var data = await Task.Run(() => services.Assistant.InterpretAsync(all, cts.Token), cts.Token);
            await AnswerAsync(data, cts.Token);
        }
        catch (OperationCanceledException) { Entries.Add(new NoteEntry(L.Get("Assistant_Cancelled"))); }
        catch (AssistantException e) { Entries.Add(new NoteEntry(L.Get("Assistant_Error" + e.Kind))); }
        catch (Exception) { Entries.Add(new NoteEntry(L.Get("Check_Error"))); }
        finally
        {
            _cts = null;
            IsBusy = false;
        }
    }

    private async Task AnswerAsync(Interpretation data, CancellationToken ct)
    {
        if (data.IsEmpty)
        {
            _pending.Clear();
            Entries.Add(new NoteEntry(L.Get("Assistant_OutOfScope")));
            return;
        }

        Entries.Add(new UnderstoodEntry(Describe(data), Guessed(data.Guessed), new RelayCommand(() => fix(data))));
        if (data is { Platform: { } platform, Package: { } package })
        {
            _pending.Clear();
            var query = new CheckQuery(platform, package, data.Version, data.Cve);
            var result = await Task.Run(() => services.Checker.CheckAsync(query, ct), ct);
            var f = result.Overall;
            var about = data.Cve ?? (f.Verdict == Verdict.Vulnerable ? result.Items[0].Cve : null);
            var backport = CheckText.Backport(query, result);
            var answer = new AnswerEntry
            {
                Verdict = Display.Verdict(f.Verdict), VerdictKind = Display.VerdictKind(f.Verdict),
                Origin = CheckText.Source(f) is { } source ? L.Format("Assistant_Engine", source) : L.Get("Assistant_EngineNoSource"),
                Reason = string.Join(' ', new[] { CheckText.Explain(query, result), backport }.Where(s => s is not null)),
                CveName = L.Get("Assistant_SeeCheck"), OpenCommand = new RelayCommand(() => check(query)),
            };
            Entries.Add(answer);
            await ExplainAsync(answer, f.Verdict, about, new()
            {
                ["system"] = Display.Platform(platform), ["package"] = package, ["installed_version"] = data.Version, ["reason"] = answer.Reason,
                ["fixed_version"] = f.FixedVersion, ["source"] = CheckText.Source(f),
            }, ct);
            return;
        }

        if (data.Cve is { } cve)
        {
            var detail = await Task.Run(() => services.Queries.GetDetailAsync(cve, ct), ct);
            if (detail is null) Entries.Add(new NoteEntry(L.Get("Detail_Missing")));
            else
            {
                var answer = new AnswerEntry { Reason = detail.Cve.Title ?? cve.ToString(), CveName = L.Format("Assistant_SeeCve", cve), OpenCommand = new RelayCommand(() => open(cve)) };
                Entries.Add(answer);
                await ExplainAsync(answer, null, cve, [], ct);
            }
        }

        // Asked last, so it stays next to the box where the user writes.
        var missing = new[] { data.Platform is null ? "Assistant_MissingPlatform" : null, data.Package is null ? "Assistant_MissingPackage" : null, data.Version is null ? "Assistant_MissingVersion" : null };
        Entries.Add(new NoteEntry(L.Format("Assistant_Missing", string.Join(", ", missing.OfType<string>().Select(L.Get)))));
    }

    /// <summary>If the model fails, the verdict stays: it never depended on it.</summary>
    private async Task ExplainAsync(AnswerEntry answer, Verdict? verdict, CveId? cve, Dictionary<string, string?> facts, CancellationToken ct)
    {
        try
        {
            if (cve is { } id && await Task.Run(() => services.Queries.GetDetailAsync(id, ct), ct) is { } d)
            {
                facts["cve"] = id.ToString();
                facts["cve_title"] = d.Cve.Title;
                facts["cve_description"] = d.Cve.Description;
                facts["severity"] = Display.Severity(d.Cve.Severity);
                facts["known_exploited"] = d.Kev is null ? null : "yes, listed in CISA KEV";
            }

            var language = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName;
            answer.Explanation = await Task.Run(() => services.Assistant.ExplainAsync(verdict, facts, language, ct), ct);
            answer.ExplanationNote = L.Get(answer.Explanation is null ? "Assistant_Discarded" : "Assistant_Written");
        }
        catch (OperationCanceledException)
        {
            answer.ExplanationNote = L.Get("Assistant_Cancelled");
        }
        catch (AssistantException e)
        {
            answer.ExplanationNote = L.Format("Assistant_NoExplanation", L.Get("Assistant_Error" + e.Kind));
        }
    }

    private static string Describe(Interpretation d) => string.Join(". ", new[]
    {
        d.Platform is { } p ? L.Format("Assistant_Platform", Display.Platform(p)) : null,
        d.Package is { } k ? L.Format("Assistant_Package", k) : null,
        d.Version is { } v ? L.Format("Assistant_Version", v) : null,
        d.Cve is { } c ? L.Format("Assistant_Cve", c) : null,
    }.OfType<string>()) + ".";

    private static string? Guessed(Guess g)
    {
        if (g == Guess.None) return null;
        var names = new[] { (Guess.Platform, "Assistant_MissingPlatform"), (Guess.Package, "Assistant_MissingPackage"), (Guess.Cve, "Assistant_GuessCve") };
        return L.Format("Assistant_Guessed", string.Join(", ", names.Where(n => g.HasFlag(n.Item1)).Select(n => L.Get(n.Item2))));
    }
}
