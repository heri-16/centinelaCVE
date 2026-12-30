using Avalonia;
using Avalonia.Controls;
using CentinelaCVE.Core;

namespace CentinelaCVE.Desktop.Controls;

public enum BadgeKind { Neutral, Critical, High, Medium, Low, Ok }

/// <summary>Colored label. The text always carries the meaning; color only reinforces it.</summary>
public sealed class Badge : Border
{
    public static readonly StyledProperty<string?> TextProperty = AvaloniaProperty.Register<Badge, string?>(nameof(Text));
    public static readonly StyledProperty<BadgeKind> KindProperty = AvaloniaProperty.Register<Badge, BadgeKind>(nameof(Kind));

    private readonly TextBlock _label = new();

    public Badge()
    {
        Child = _label;
        Classes.Add("Neutral");
    }

    public string? Text { get => GetValue(TextProperty); set => SetValue(TextProperty, value); }
    public BadgeKind Kind { get => GetValue(KindProperty); set => SetValue(KindProperty, value); }

    public static BadgeKind For(Severity severity) => severity switch
    {
        Severity.Critical => BadgeKind.Critical,
        Severity.High => BadgeKind.High,
        Severity.Medium => BadgeKind.Medium,
        Severity.Low => BadgeKind.Low,
        _ => BadgeKind.Neutral,
    };

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == TextProperty) _label.Text = Text;
        if (change.Property == KindProperty)
            foreach (var kind in Enum.GetValues<BadgeKind>()) Classes.Set(kind.ToString(), kind == Kind);
    }
}
