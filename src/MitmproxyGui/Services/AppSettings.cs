using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace MitmproxyGui.Services;

public static class AppPaths
{
    /// <summary>%LOCALAPPDATA%\mitmproxyGUI, or MITMPROXYGUI_DATA_DIR when set (portable use / testing).</summary>
    public static string DataDir { get; } =
        Environment.GetEnvironmentVariable("MITMPROXYGUI_DATA_DIR") is { Length: > 0 } custom
            ? Path.GetFullPath(custom)
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "mitmproxyGUI");

    public static string SettingsFile => Path.Combine(DataDir, "settings.json");
    public static string AddonFile => Path.Combine(DataDir, "addon", "mitmgui_bridge.py");

    /// <summary>Flows carried over when the backend process is restarted.</summary>
    public static string SnapshotFile => Path.Combine(DataDir, "session.mitm");

    /// <summary>Block list handed to a starting backend (active before the first connection).</summary>
    public static string BlockListFile => Path.Combine(DataDir, "blocklist.json");
}

public sealed class ProxySnapshot
{
    public int ProxyEnable { get; set; }
    public string? ProxyServer { get; set; }
    public string? ProxyOverride { get; set; }
    public string? AutoConfigUrl { get; set; }
}

public sealed class AppSettings
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        // window position defaults to NaN (= not saved yet)
        NumberHandling = System.Text.Json.Serialization.JsonNumberHandling.AllowNamedFloatingPointLiterals,
    };

    // --- backend ---
    public string MitmdumpPath { get; set; } = "";
    public string ListenHost { get; set; } = "127.0.0.1";
    public int ListenPort { get; set; } = 8080;
    public string Mode { get; set; } = "regular";
    public string ModeArgument { get; set; } = "";

    /// <summary>Last argument used for each mode (restored when switching back).</summary>
    public Dictionary<string, string> ModeArguments { get; set; } = [];

    /// <summary>Switches the mode, remembering the current argument and restoring the new mode's one.</summary>
    public void SwitchMode(string mode)
    {
        ModeArguments[Mode.Trim()] = ModeArgument;
        Mode = mode;
        ModeArgument = ModeArguments.GetValueOrDefault(mode.Trim(), "");
    }
    public bool SslInsecure { get; set; }
    public string IgnoreHosts { get; set; } = "";
    public string ExtraArgs { get; set; } = "";

    /// <summary>mitmproxy addon scripts (.py), one path per line.</summary>
    public string Scripts { get; set; } = "";

    public int BodyLimitKb { get; set; } = 5 * 1024;
    public int MaxFlows { get; set; } = 5000;

    // --- system proxy ---
    public bool SetSystemProxy { get; set; }
    public string ProxyBypass { get; set; } = "<local>;localhost;127.*;::1";

    /// <summary>Original Windows proxy settings while ours are applied (crash recovery).</summary>
    public ProxySnapshot? SavedSystemProxy { get; set; }

    // --- block list ---
    public bool BlockEnabled { get; set; } = true;

    /// <summary>One rule per line (URL prefix, host, * wildcard, $ exact, ~filter, py:expr, # comment).</summary>
    public string BlockRules { get; set; } = "";

    public List<string> BlockRuleLines() => BlockRules.Replace("\r\n", "\n").Split('\n').Select(l => l.Trim()).ToList();

    [JsonIgnore]
    public int BlockRuleCount => BlockRuleLines().Count(l => l.Length > 0 && !l.StartsWith('#'));

    // --- intercept ---
    public string InterceptFilter { get; set; } = "";
    public bool InterceptRequests { get; set; } = true;
    public bool InterceptResponses { get; set; } = true;

    // --- view ---
    public string Theme { get; set; } = "System";
    public bool AutoScroll { get; set; } = true;
    public bool ShowLog { get; set; } = true;
    public double WindowLeft { get; set; } = double.NaN;
    public double WindowTop { get; set; } = double.NaN;
    public double WindowWidth { get; set; } = 1360;
    public double WindowHeight { get; set; } = 860;
    public bool WindowMaximized { get; set; }
    /// <summary>Share of the width used by the detail pane (0..1).</summary>
    public double DetailsRatio { get; set; } = 0.42;
    public double LogHeight { get; set; } = 140;

    public static AppSettings Load()
    {
        try
        {
            if (File.Exists(AppPaths.SettingsFile))
            {
                var s = JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(AppPaths.SettingsFile), JsonOptions);
                if (s is not null)
                    return s.Normalize();
            }
        }
        catch (Exception)
        {
            // corrupted settings -> defaults
        }
        return new AppSettings();
    }

    public void Save()
    {
        try
        {
            Directory.CreateDirectory(AppPaths.DataDir);
            var tmp = AppPaths.SettingsFile + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(this, JsonOptions));
            File.Move(tmp, AppPaths.SettingsFile, overwrite: true);
        }
        catch (Exception)
        {
            // settings are best effort
        }
    }

    public AppSettings Clone() =>
        JsonSerializer.Deserialize<AppSettings>(JsonSerializer.Serialize(this, JsonOptions), JsonOptions)!;

    /// <summary>Copies the values edited in the settings dialog.</summary>
    public void CopyEditableFrom(AppSettings o)
    {
        MitmdumpPath = o.MitmdumpPath;
        ListenHost = o.ListenHost;
        ListenPort = o.ListenPort;
        Mode = o.Mode;
        ModeArgument = o.ModeArgument;
        SslInsecure = o.SslInsecure;
        IgnoreHosts = o.IgnoreHosts;
        ExtraArgs = o.ExtraArgs;
        Scripts = o.Scripts;
        BodyLimitKb = o.BodyLimitKb;
        MaxFlows = o.MaxFlows;
        Theme = o.Theme;
        ProxyBypass = o.ProxyBypass;
    }

    private AppSettings Normalize()
    {
        if (ListenPort is < 1 or > 65535) ListenPort = 8080;
        if (BodyLimitKb < 0) BodyLimitKb = 5 * 1024;
        if (MaxFlows < 100) MaxFlows = 100;
        if (string.IsNullOrWhiteSpace(Mode)) Mode = "regular";
        if (WindowWidth < 400) WindowWidth = 1360;
        if (WindowHeight < 300) WindowHeight = 860;
        return this;
    }

    public IReadOnlyList<string> ScriptList() =>
        Scripts.Split('\n')
            .Select(line => line.Trim().Trim('"'))
            .Where(line => line.Length > 0 && !line.StartsWith('#'))
            .Select(Environment.ExpandEnvironmentVariables)
            .ToList();

    /// <summary>The value given to mitmdump's --mode option.</summary>
    [JsonIgnore]
    public string ModeSpec
    {
        get
        {
            var mode = Mode.Trim();
            var arg = ModeArgument.Trim();
            return arg.Length == 0 ? mode : $"{mode}:{arg}";
        }
    }

    /// <summary>Modes in which clients talk to mitmproxy as an explicit proxy.</summary>
    [JsonIgnore]
    public bool IsExplicitProxyMode => Mode.Trim() is "regular" or "upstream" or "socks5";
}
