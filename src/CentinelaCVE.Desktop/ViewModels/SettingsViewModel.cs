using System.Globalization;
using CentinelaCVE.Desktop.Localization;
using CentinelaCVE.Infrastructure;
using CentinelaCVE.Infrastructure.Agent;
using CentinelaCVE.Infrastructure.Alerts;
using CentinelaCVE.Infrastructure.Assistant;
using CentinelaCVE.Infrastructure.Data;
using CentinelaCVE.Infrastructure.Localization;
using CentinelaCVE.Infrastructure.Secrets;
using CentinelaCVE.Infrastructure.Settings;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CentinelaCVE.Desktop.ViewModels;

public sealed record Option<T>(T Value, string Name)
{
    /// <summary>What the drop-down list shows.</summary>
    public override string ToString() => Name;
}

/// <summary>
/// A key the user can type or remove. The database only remembers that it exists,
/// so opening this screen does not ask to unlock the keyring.
/// </summary>
public sealed partial class SecretField(AppServices services, string name, Action<string> report) : ObservableObject
{
    private string Reference => "keyring." + name;

    [ObservableProperty] private string? _text;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(State))]
    [NotifyCanExecuteChangedFor(nameof(RemoveCommand))]
    private bool _isSaved;

    public string State => L.Get(IsSaved ? "Settings_SecretSaved" : "Settings_SecretNone");
    public string? Typed => string.IsNullOrWhiteSpace(Text) ? null : Text.Trim();
    public bool Exists => IsSaved || Typed is not null;

    public async Task LoadAsync()
    {
        Text = null;
        IsSaved = await Task.Run(() => services.Settings.GetAsync(Reference)) == "1";
    }

    public async Task SaveAsync()
    {
        if (Typed is not { } value) return;
        await Task.Run(async () =>
        {
            await services.Secrets.SetAsync(name, value);
            await services.Settings.SetAsync(Reference, "1");
        });
        IsSaved = true;
        Text = null;
    }

    [RelayCommand(CanExecute = nameof(IsSaved))]
    private async Task RemoveAsync()
    {
        try
        {
            await Task.Run(async () =>
            {
                await services.Secrets.DeleteAsync(name);
                await services.Settings.SetAsync(Reference, "0");
            });
            IsSaved = false;
        }
        catch (Exception)
        {
            report(L.Get("Settings_Keyring"));
        }
    }
}

public sealed partial class SettingsViewModel : ObservableObject
{
    private readonly AppServices _services;

    [ObservableProperty] private Option<int>? _frequency;
    [ObservableProperty] private Option<AlertLevel>? _level;
    [ObservableProperty] private Option<string>? _theme;
    [ObservableProperty] private bool _background;
    [ObservableProperty] private bool _desktop;
    [ObservableProperty] private bool _telegramEnabled;
    [ObservableProperty] private bool _telegramDetails;
    [ObservableProperty] private string? _chat;
    [ObservableProperty] private bool _mailEnabled;
    [ObservableProperty] private bool _mailDetails;
    [ObservableProperty] private string? _host;
    [ObservableProperty] private string? _port;
    [ObservableProperty] private string? _user;
    [ObservableProperty] private string? _from;
    [ObservableProperty] private string? _to;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(UsesClaude), nameof(UsesOllama))]
    private Option<AssistantProvider>? _provider;
    [ObservableProperty] private Option<string>? _language;
    [ObservableProperty] private Option<string>? _claudeModel;
    [ObservableProperty] private string? _ollamaUrl;
    [ObservableProperty] private string? _ollamaModel;
    [ObservableProperty] private IReadOnlyList<string> _ollamaModels = [];
    [ObservableProperty] private string? _status;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SaveCommand), nameof(TestTelegramCommand), nameof(TestMailCommand), nameof(TestDesktopCommand), nameof(FindChatCommand), nameof(FindModelsCommand))]
    private bool _isBusy;

    public SettingsViewModel(AppServices services)
    {
        _services = services;
        Token = new(services, SecretNames.TelegramToken, s => Status = s);
        Password = new(services, SecretNames.MailPassword, s => Status = s);
        ClaudeKey = new(services, SecretNames.ClaudeKey, s => Status = s);
        NvdKey = new(services, SecretNames.NvdKey, s => Status = s);
    }

    public SecretField Token { get; }
    public SecretField Password { get; }
    public SecretField ClaudeKey { get; }
    public bool UsesClaude => Provider?.Value == AssistantProvider.Claude;
    public bool UsesOllama => Provider?.Value == AssistantProvider.Ollama;

    public IReadOnlyList<Option<AssistantProvider>> Providers { get; } =
        [new(AssistantProvider.None, L.Get("Settings_AssistantNone")), new(AssistantProvider.Claude, L.Get("Settings_AssistantClaude")), new(AssistantProvider.Ollama, L.Get("Settings_AssistantOllama"))];

    public IReadOnlyList<Option<string>> ClaudeModels { get; } =
        [new("claude-opus-5-6", "Claude Opus 5.6"), new("claude-sonnet-5-6", "Claude Sonnet 5.6"), new("claude-haiku-5-5", "Claude Haiku 5.5")];

    public SecretField NvdKey { get; }

    public IReadOnlyList<Option<int>> Frequencies { get; } = [.. Preferences.SyncChoices.Select(h => new Option<int>(h, h switch
    {
        0 => L.Get("Settings_Manual"),
        1 => L.Get("Settings_EveryHour"),
        24 => L.Get("Settings_Daily"),
        _ => L.Format("Settings_EveryHours", h),
    }))];

    public IReadOnlyList<Option<AlertLevel>> Levels { get; } =
        [new(AlertLevel.Kev, L.Get("Settings_LevelKev")), new(AlertLevel.Critical, L.Get("Settings_LevelCritical")), new(AlertLevel.High, L.Get("Settings_LevelHigh"))];

    public IReadOnlyList<Option<string>> Themes { get; } =
        [new(ViewModels.Theme.System, L.Get("Settings_ThemeSystem")), new(ViewModels.Theme.Light, L.Get("Settings_ThemeLight")), new(ViewModels.Theme.Dark, L.Get("Settings_ThemeDark"))];

    /// <summary>Each language under its own name, so it can be found from any other.</summary>
    public IReadOnlyList<Option<string>> AvailableLanguages { get; } = [.. Languages.All.Select(l => new Option<string>(l.Code, l.Name))];

    public void SelectTheme(string? value) => Theme = Themes.FirstOrDefault(t => t.Value == value) ?? Themes[0];

    public async Task LoadAsync()
    {
        try
        {
            var p = await Task.Run(() => Preferences.LoadAsync(_services.Settings));
            SelectTheme(await Task.Run(() => _services.Settings.GetAsync(ViewModels.Theme.Key)));
            var language = await Task.Run(() => _services.Settings.GetAsync(Languages.Key));
            Language = AvailableLanguages.FirstOrDefault(l => l.Value == language) ?? AvailableLanguages[0];
            Frequency = Frequencies.Single(f => f.Value == p.SyncHours);
            Level = Levels.Single(l => l.Value == p.Level);
            Background = _services.Agent.IsInstalled;
            Desktop = p.Desktop;
            (TelegramEnabled, Chat, TelegramDetails) = (p.Telegram.Enabled, p.Telegram.ChatId, p.Telegram.Details);
            (MailEnabled, Host, Port, User, From, To, MailDetails) = (p.Mail.Enabled, p.Mail.Host, p.Mail.Port.ToString(CultureInfo.InvariantCulture), p.Mail.User, p.Mail.From, p.Mail.To, p.Mail.Details);
            await Token.LoadAsync();
            await Password.LoadAsync();
            await NvdKey.LoadAsync();
            await ClaudeKey.LoadAsync();
            var a = await Task.Run(() => AssistantOptions.LoadAsync(_services.Settings));
            Provider = Providers.Single(o => o.Value == a.Provider);
            ClaudeModel = ClaudeModels.Single(o => o.Value == a.ClaudeModel);
            OllamaModels = a.OllamaModel.Length > 0 ? [a.OllamaModel] : [];
            (OllamaUrl, OllamaModel) = (a.OllamaUrl, a.OllamaModel);
            Status = null;
        }
        catch (Exception)
        {
            Status = L.Get("Settings_LoadError");
        }
    }

    /// <summary>Keeps the service pointing to the application after an update.</summary>
    public async Task RefreshAgentAsync()
    {
        try { await Task.Run(() => _services.Agent.RefreshAsync()); }
        catch (Exception) { /* Settings shows it as off, and the window synchronizes meanwhile. */ }
    }

    private Preferences Read() => new(Frequency?.Value ?? 6, Background, Level?.Value ?? AlertLevel.Critical, Desktop,
        new(TelegramEnabled, Chat?.Trim() ?? "", TelegramDetails),
        new(MailEnabled, Host?.Trim() ?? "", int.TryParse(Port, NumberStyles.None, CultureInfo.InvariantCulture, out var port) ? port : 0, User?.Trim() ?? "", From?.Trim() ?? "", To?.Trim() ?? "", MailDetails));

    private string? TelegramProblem(Preferences p) =>
        !Token.Exists ? "Settings_NeedsToken" : TelegramChannel.IsChat(p.Telegram.ChatId) ? null : "Settings_BadChat";

    private string? MailProblem(Preferences p) =>
        !MailChannel.IsValid(p.Mail) ? "Settings_BadMail" : p.Mail.User.Length > 0 && !Password.Exists ? "Settings_NeedsPassword" : null;

    private bool IsIdle() => !IsBusy;

    [RelayCommand(CanExecute = nameof(IsIdle))]
    private Task SaveAsync() => RunAsync(async () => Status = L.Get(await StoreAsync(Read()) ?? (Language?.Value == Languages.Current ? "Settings_Saved" : "Settings_LanguageRestart")));

    [RelayCommand(CanExecute = nameof(IsIdle))]
    private Task TestDesktopAsync() => TestAsync(AlertChannel.Desktop, _ => null);

    [RelayCommand(CanExecute = nameof(IsIdle))]
    private Task TestTelegramAsync() => TestAsync(AlertChannel.Telegram, TelegramProblem);

    /// <summary>Lists what Ollama has installed, so nobody has to know the names.</summary>
    [RelayCommand(CanExecute = nameof(IsIdle))]
    private Task FindModelsAsync() => RunAsync(async () =>
    {
        var url = OllamaUrl?.Trim() ?? "";
        if (!AssistantOptions.IsLocal(url))
        {
            Status = L.Get("Settings_BadOllama");
            return;
        }

        try
        {
            var chosen = OllamaModel;
            OllamaModels = await Task.Run(() => _services.Assistant.ListLocalModelsAsync(url));
            OllamaModel = OllamaModels.Contains(chosen) ? chosen : OllamaModels.FirstOrDefault();
            Status = OllamaModels.Count == 0 ? L.Get("Settings_OllamaEmpty") : L.Format("Settings_OllamaFound", OllamaModels.Count);
        }
        catch (AssistantException)
        {
            Status = L.Get("Settings_OllamaOff");
        }
    });

    [RelayCommand(CanExecute = nameof(IsIdle))]
    private Task FindChatAsync() => RunAsync(async () =>
    {
        try
        {
            var typed = Token.Typed;
            var chat = await Task.Run(() => _services.Telegram.FindChatAsync(typed));
            if (chat is not null) Chat = chat;
            Status = L.Get(chat is null ? "Settings_ChatNone" : "Settings_ChatFound");
        }
        catch (DeliveryException e)
        {
            Status = L.Format("Settings_ChatFailed", L.Get("Delivery_" + e.Kind));
        }
    });

    [RelayCommand(CanExecute = nameof(IsIdle))]
    private Task TestMailAsync() => TestAsync(AlertChannel.Mail, MailProblem);

    /// <summary>Saves first, so what is tested is what will be used.</summary>
    private Task TestAsync(AlertChannel channel, Func<Preferences, string?> problem) => RunAsync(async () =>
    {
        var p = Read();
        if ((problem(p) ?? await StoreAsync(p)) is { } error)
        {
            Status = L.Get(error);
            return;
        }

        Status = L.Get("Settings_Testing");
        try
        {
            await Task.Run(() => _services.Delivery.TestAsync(channel, p));
            Status = L.Get("Settings_TestOk");
        }
        catch (DeliveryException e)
        {
            Status = L.Format("Settings_TestFailed", L.Get("Delivery_" + e.Kind));
        }
    });

    private async Task RunAsync(Func<Task> work)
    {
        IsBusy = true;
        try { await work(); }
        catch (KeyringUnavailableException) { Status = L.Get("Settings_Keyring"); }
        catch (Exception) { Status = L.Get("Settings_SaveError"); }
        finally { IsBusy = false; }
    }

    /// <summary>Returns the text of what is wrong, or null when everything was stored.</summary>
    private async Task<string?> StoreAsync(Preferences p)
    {
        if (Token.Typed is { } token && !TelegramChannel.IsToken(token)) return "Settings_BadToken";
        if (NvdKey.Typed is { } key && !Guid.TryParse(key, out _)) return "Settings_BadKey";
        var assistant = new AssistantOptions(Provider?.Value ?? AssistantProvider.None, ClaudeModel?.Value ?? AssistantOptions.ClaudeModels[0],
            OllamaUrl?.Trim() is { Length: > 0 } url ? url : AssistantOptions.DefaultOllama, OllamaModel ?? "");
        if (assistant.Provider == AssistantProvider.Claude && !ClaudeKey.Exists) return "Settings_NeedsClaudeKey";
        if (!AssistantOptions.IsLocal(assistant.OllamaUrl)) return "Settings_BadOllama";
        if (assistant.Provider == AssistantProvider.Ollama && assistant.OllamaModel.Length == 0) return "Settings_NeedsModel";
        if (p.Telegram.Enabled && TelegramProblem(p) is { } telegram) return telegram;
        if (p.Mail.Enabled && MailProblem(p) is { } mail) return mail;

        await Token.SaveAsync();
        await Password.SaveAsync();
        await NvdKey.SaveAsync();
        await ClaudeKey.SaveAsync();
        var theme = Theme?.Value ?? ViewModels.Theme.System;
        var language = Language?.Value ?? Languages.All[0].Code;
        await Task.Run(async () =>
        {
            await p.SaveAsync(_services.Settings);
            await assistant.SaveAsync(_services.Settings);
            await _services.Settings.SetAsync(ViewModels.Theme.Key, theme);
            await _services.Settings.SetAsync(Languages.Key, language);
        });
        ViewModels.Theme.Apply(theme);

        if (p.Background == _services.Agent.IsInstalled) return null;
        try
        {
            await Task.Run(() => p.Background ? _services.Agent.EnableAsync() : _services.Agent.DisableAsync());
            return null;
        }
        catch (Exception e) when (e is AgentUnavailableException or IOException or UnauthorizedAccessException)
        {
            Background = _services.Agent.IsInstalled;
            return "Settings_NoSystemd";
        }
    }
}
