using System.Globalization;
using Microsoft.Data.Sqlite;

namespace CentinelaCVE.Infrastructure.Localization;

/// <summary>
/// The language chosen in the settings, for the window and for the agent. Spanish until the user picks another one:
/// many systems are installed in English by people who prefer to read in Spanish.
/// To add a language, translate Strings.resx and Messages.resx and list it here.
/// </summary>
public static class Languages
{
    public const string Key = "language";

    public static IReadOnlyList<(string Code, string Name, string Culture)> All { get; } = [("es", "Español", "es-ES"), ("en", "English", "en-US")];

    public static string Current => CultureInfo.CurrentUICulture.TwoLetterISOLanguageName;

    /// <summary>In English, day/month and month/day look the same; the ISO form cannot be misread.</summary>
    public static string DateFormat => Current == "en" ? "yyyy-MM-dd" : "dd/MM/yyyy";

    /// <summary>Must run before any text is shown. Texts, dates and numbers follow the same language.</summary>
    public static void Apply(AppPaths paths)
    {
        var code = Read(paths);
        var culture = CultureInfo.GetCultureInfo((All.FirstOrDefault(l => l.Code == code) is { Code: not null } known ? known : All[0]).Culture);
        CultureInfo.DefaultThreadCurrentCulture = CultureInfo.CurrentCulture = culture;
        CultureInfo.DefaultThreadCurrentUICulture = CultureInfo.CurrentUICulture = culture;
    }

    private static string? Read(AppPaths paths)
    {
        if (!File.Exists(paths.User)) return null;
        try
        {
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = paths.User, Mode = SqliteOpenMode.ReadOnly, Pooling = false, DefaultTimeout = 5 }.ToString());
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = "SELECT Value FROM Setting WHERE Key = $key";
            command.Parameters.AddWithValue("$key", Key);
            return command.ExecuteScalar() as string;
        }
        catch (SqliteException)
        {
            return null; // The window reports a damaged database later, in the default language.
        }
    }
}
