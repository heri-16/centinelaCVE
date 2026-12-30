using System.Text;

namespace CentinelaCVE.Infrastructure.Sources;

/// <summary>Minimal RFC 4180 reader: quoted fields, doubled quotes and line breaks inside quotes.</summary>
public static class Csv
{
    private const int MaxField = 1_000_000;

    public static IEnumerable<List<string>> Read(TextReader reader, char separator = ',')
    {
        var row = new List<string>();
        var field = new StringBuilder();
        bool quoted = false, any = false;
        int c;
        while ((c = reader.Read()) >= 0)
        {
            any = true;
            if (quoted)
            {
                if (c != '"') field.Append((char)c);
                else if (reader.Peek() == '"') field.Append((char)reader.Read());
                else quoted = false;
                if (field.Length > MaxField) throw new InvalidDataException("CSV field too long");
            }
            else if (c == '"') quoted = true;
            else if (c == separator) { row.Add(field.ToString()); field.Clear(); }
            else if (c == '\n')
            {
                row.Add(field.ToString());
                field.Clear();
                yield return row;
                row = [];
                any = false;
            }
            else if (c != '\r') field.Append((char)c);
        }

        if (quoted) throw new InvalidDataException("Unterminated CSV field");
        if (!any) yield break;
        row.Add(field.ToString());
        yield return row;
    }
}
