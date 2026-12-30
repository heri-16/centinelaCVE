using System.Globalization;
using System.Resources;

namespace CentinelaCVE.Infrastructure.Localization;

/// <summary>Texts of notifications and messages, needed also when no window exists.</summary>
public static class Messages
{
    private static readonly ResourceManager Resources = new("CentinelaCVE.Infrastructure.Localization.Messages", typeof(Messages).Assembly);

    public static string Get(string key) => Resources.GetString(key, CultureInfo.CurrentUICulture) ?? key;
    public static string Format(string key, params object[] args) => string.Format(CultureInfo.CurrentCulture, Get(key), args);
}
