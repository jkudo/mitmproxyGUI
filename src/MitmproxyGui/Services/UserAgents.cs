namespace MitmproxyGui.Services;

/// <summary>One entry of the User-Agent selector; an empty value means "leave the requests unchanged".</summary>
public sealed record UserAgentPreset(string Key, string Name, string Value)
{
    /// <summary>The display name (also what screen readers and UI automation see for list items).</summary>
    public override string ToString() => Name;
}

/// <summary>
/// The User-Agent presets offered in the toolbar. The version numbers are those current when this
/// list was written; "Custom" (Settings → User-Agent) takes any other string.
/// </summary>
public static class UserAgents
{
    public const string CustomKey = "custom";

    public static IReadOnlyList<UserAgentPreset> Presets { get; } =
    [
        new("", "Don't change", ""),
        new("chrome-windows", "Chrome (Windows)",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"),
        new("edge-windows", "Edge (Windows)",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36 Edg/149.0.0.0"),
        new("firefox-windows", "Firefox (Windows)",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:152.0) Gecko/20100101 Firefox/152.0"),
        new("safari-macos", "Safari (macOS)",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15"),
        new("safari-iphone", "Safari (iPhone)",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1"),
        new("chrome-android", "Chrome (Android)",
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Mobile Safari/537.36"),
        new("googlebot", "Googlebot",
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"),
        new("curl", "curl", "curl/8.15.0"),
        new(CustomKey, "Custom", ""),
    ];

    /// <summary>The User-Agent to send, or null to leave requests unchanged.</summary>
    public static string? Resolve(string? key, string? custom)
    {
        key ??= "";
        if (key == CustomKey)
            return custom?.Trim() is { Length: > 0 } text ? text : null;
        return Presets.FirstOrDefault(p => p.Key == key) is { Value.Length: > 0 } preset ? preset.Value : null;
    }

    /// <summary>A User-Agent is one header line: no line breaks.</summary>
    public static bool IsValid(string text) => !text.Contains('\r') && !text.Contains('\n') && !text.Contains('\0');
}
