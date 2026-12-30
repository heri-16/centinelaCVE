namespace CentinelaCVE.Infrastructure;

public static class SafeUrl
{
    /// <summary>Only http(s) links from external data are kept or opened.</summary>
    public static bool IsWeb(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) && (u.Scheme == Uri.UriSchemeHttps || u.Scheme == Uri.UriSchemeHttp);
}
