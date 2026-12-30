namespace CentinelaCVE.Core;

public enum Severity { Unknown = 0, None = 1, Low = 2, Medium = 3, High = 4, Critical = 5 }

public static class SeverityScale
{
    /// <summary>CVSS v3/v4 qualitative rating. CVSS v2 has no "critical" band.</summary>
    public static Severity FromScore(double? score, bool isVersion2 = false) => score switch
    {
        null or < 0 or > 10 => Severity.Unknown,
        0 when !isVersion2 => Severity.None,
        < 4.0 => Severity.Low,
        < 7.0 => Severity.Medium,
        < 9.0 => Severity.High,
        _ => isVersion2 ? Severity.High : Severity.Critical,
    };
}
