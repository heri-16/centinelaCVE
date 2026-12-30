using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Anthropic;
using Anthropic.Exceptions;
using Anthropic.Models.Beta.Messages;

namespace CentinelaCVE.Infrastructure.Assistant;

public enum AssistantErrorKind { NotConfigured, Keyring, Network, Credentials, Credit, RateLimited, Refused, InvalidReply, ModelMissing }

/// <summary>Carries only a category: the original message could include what the user wrote.</summary>
public sealed class AssistantException(AssistantErrorKind kind) : Exception(kind.ToString())
{
    public AssistantErrorKind Kind { get; } = kind;
}

/// <summary>Turns a text into JSON with the given shape. It has no tools and no access to the databases.</summary>
public interface ILanguageModel
{
    Task<string> AskAsync(string instructions, string text, JsonElement schema, CancellationToken ct = default);
}

public sealed class ClaudeModel(HttpClient http, string key, string model) : ILanguageModel
{
    public async Task<string> AskAsync(string instructions, string text, JsonElement schema, CancellationToken ct = default)
    {
        // Fixed address: an environment variable must not send the key anywhere else.
        var client = new AnthropicClient { ApiKey = key, BaseUrl = "https://api.anthropic.com", HttpClient = http, Timeout = TimeSpan.FromMinutes(2) };
        var request = new MessageCreateParams
        {
            Model = model,
            MaxTokens = 16000,
            System = instructions,
            Messages = [new BetaUserMessageParam { Content = text }],
            // Short extraction and short explanations: little reasoning is enough.
            OutputConfig = new BetaOutputConfig
            {
                Effort = Effort.Low,
                Format = new BetaJsonOutputFormat { Schema = schema.EnumerateObject().ToDictionary(p => p.Name, p => p.Value) },
            },
        };
        // Questions about vulnerabilities can be declined by mistake; another model then answers in the same call. Haiku has no such option.
        if (!model.StartsWith("claude-haiku", StringComparison.Ordinal))
            request = request with { Betas = ["server-side-fallback-2026-07-01"], Fallbacks = new Default() };

        try
        {
            var reply = await client.Beta.Messages.Create(request, ct);
            if (reply.StopReason == "refusal") throw new AssistantException(AssistantErrorKind.Refused);
            if (reply.StopReason != "end_turn") throw new AssistantException(AssistantErrorKind.InvalidReply);
            return reply.Content.Select(b => b.Value).OfType<BetaTextBlock>().LastOrDefault()?.Text ?? throw new AssistantException(AssistantErrorKind.InvalidReply);
        }
        catch (Exception e) when (e is not AssistantException && !ct.IsCancellationRequested)
        {
            throw new AssistantException(e switch
            {
                AnthropicUnauthorizedException or AnthropicForbiddenException => AssistantErrorKind.Credentials,
                AnthropicPaymentRequiredException => AssistantErrorKind.Credit,
                AnthropicNotFoundException => AssistantErrorKind.ModelMissing,
                AnthropicRateLimitException or AnthropicOverloadedException => AssistantErrorKind.RateLimited,
                // An account without credit is answered as a bad request, told apart only by its text.
                AnthropicBadRequestException b when b.Message.Contains("credit balance", StringComparison.OrdinalIgnoreCase) => AssistantErrorKind.Credit,
                AnthropicIOException or HttpRequestException or TaskCanceledException or Anthropic5xxException => AssistantErrorKind.Network,
                _ => AssistantErrorKind.InvalidReply,
            });
        }
    }
}

/// <summary>A model that runs on this computer.</summary>
public sealed class OllamaModel(HttpClient http, string url, string model) : ILanguageModel
{
    public async Task<string> AskAsync(string instructions, string text, JsonElement schema, CancellationToken ct = default)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        // Without a graphics card, a local model can take minutes.
        timeout.CancelAfter(TimeSpan.FromMinutes(5));
        try
        {
            using var body = JsonContent.Create(new
            {
                model, stream = false, format = schema, options = new { temperature = 0 },
                messages = new[] { new { role = "system", content = instructions }, new { role = "user", content = text } },
            });
            await body.LoadIntoBufferAsync(timeout.Token); // Sent with its length, not in chunks.
            using var response = await http.PostAsync(new Uri(new Uri(url), "/api/chat"), body, timeout.Token);
            if (response.StatusCode == HttpStatusCode.NotFound) throw new AssistantException(AssistantErrorKind.ModelMissing);
            if (!response.IsSuccessStatusCode) throw new AssistantException(AssistantErrorKind.InvalidReply);
            using var doc = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(timeout.Token));
            return doc.RootElement.GetProperty("message").GetProperty("content").GetString() ?? throw new AssistantException(AssistantErrorKind.InvalidReply);
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException) { throw new AssistantException(AssistantErrorKind.InvalidReply); }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException && !ct.IsCancellationRequested) { throw new AssistantException(AssistantErrorKind.Network); }
    }

    public static async Task<IReadOnlyList<string>> ListAsync(HttpClient http, string url, CancellationToken ct = default)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        try
        {
            using var doc = JsonDocument.Parse(await http.GetByteArrayAsync(new Uri(new Uri(url), "/api/tags"), timeout.Token));
            return [.. doc.RootElement.GetProperty("models").EnumerateArray().Select(m => m.GetProperty("name").GetString()).OfType<string>().Order(StringComparer.Ordinal)];
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException) { throw new AssistantException(AssistantErrorKind.InvalidReply); }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException && !ct.IsCancellationRequested) { throw new AssistantException(AssistantErrorKind.Network); }
    }
}
