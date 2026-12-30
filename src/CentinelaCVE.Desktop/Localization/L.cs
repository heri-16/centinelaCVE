using System.Globalization;
using System.Resources;
using Avalonia.Markup.Xaml;

namespace CentinelaCVE.Desktop.Localization;

/// <summary>Interface texts. To translate, add Strings.&lt;language&gt;.resx next to Strings.resx (Spanish).</summary>
public static class L
{
    private static readonly ResourceManager Resources = new("CentinelaCVE.Desktop.Localization.Strings", typeof(L).Assembly);

    public static string Get(string key) => Resources.GetString(key, CultureInfo.CurrentUICulture) ?? key;

    public static string Format(string key, params object?[] args) => string.Format(CultureInfo.CurrentCulture, Get(key), args);
}

/// <summary>Usage: {l:T Search_Go}</summary>
public sealed class T(string key) : MarkupExtension
{
    public override object ProvideValue(IServiceProvider serviceProvider) => L.Get(key);
}
