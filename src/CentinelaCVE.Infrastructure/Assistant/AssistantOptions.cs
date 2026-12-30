using CentinelaCVE.Infrastructure.Settings;

namespace CentinelaCVE.Infrastructure.Assistant;

public enum AssistantProvider { None = 0, Claude = 1, Ollama = 2 }

/// <summary>Off until the user turns it on. The Claude key lives in the system keyring.</summary>
public sealed record AssistantOptions(AssistantProvider Provider, string ClaudeModel, string OllamaUrl, string OllamaModel)
{
    public const string DefaultOllama = "http://127.0.0.1:11434";
    public static readonly string[] ClaudeModels = ["claude-opus-5-6", "claude-sonnet-5-6", "claude-haiku-5-5"];

    public static async Task<AssistantOptions> LoadAsync(SettingsStore store, CancellationToken ct = default)
    {
        var v = await store.GetAllAsync(ct);
        return new(
            Enum.TryParse<AssistantProvider>(v.GetValueOrDefault("assistant.provider"), out var p) && Enum.IsDefined(p) ? p : AssistantProvider.None,
            v.GetValueOrDefault("assistant.claude.model") is { } m && ClaudeModels.Contains(m) ? m : ClaudeModels[0],
            v.GetValueOrDefault("assistant.ollama.url") is { Length: > 0 } url ? url : DefaultOllama,
            v.GetValueOrDefault("assistant.ollama.model") ?? "");
    }

    public Task SaveAsync(SettingsStore store, CancellationToken ct = default) => store.SetAllAsync(new Dictionary<string, string>
    {
        ["assistant.provider"] = Provider.ToString(), ["assistant.claude.model"] = ClaudeModel, ["assistant.ollama.url"] = OllamaUrl, ["assistant.ollama.model"] = OllamaModel,
    }, ct);

    /// <summary>Ollama has neither encryption nor a password, so only this computer is accepted.</summary>
    public static bool IsLocal(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) && u.IsLoopback && (u.Scheme == Uri.UriSchemeHttp || u.Scheme == Uri.UriSchemeHttps) && u.UserInfo.Length == 0;
}
