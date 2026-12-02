using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using MitmproxyGui.Backend;
using MitmproxyGui.OpenVpn;
using MitmproxyGui.Services;

namespace MitmproxyGui.Views;

/// <summary>All settings, one tab per area (Proxy, Outbound, System Proxy, Scripts, mitmdump, GUI).</summary>
public partial class SettingsWindow : Window
{
    private readonly AppSettings _settings;

    /// <param name="current">The settings to edit (a copy is edited).</param>
    /// <param name="liveState">Provides live values such as the OpenVPN state (the main view model).</param>
    /// <param name="tab">Header of the tab to show first, e.g. "Outbound".</param>
    public SettingsWindow(AppSettings current, object? liveState = null, string? tab = null)
    {
        InitializeComponent();
        _settings = current.Clone();
        DataContext = liveState;

        // Proxy
        ListenHostBox.Text = _settings.ListenHost;
        ListenPortBox.Text = _settings.ListenPort.ToString(CultureInfo.InvariantCulture);
        ModeBox.SelectedItem = ModeBox.Items.Cast<ComboBoxItem>()
            .FirstOrDefault(i => (string)i.Content == _settings.Mode) ?? ModeBox.Items[0];
        ModeArgBox.Text = _settings.ModeArgument;
        SslInsecureBox.IsChecked = _settings.SslInsecure;
        IgnoreHostsBox.Text = _settings.IgnoreHosts;

        // Outbound (on/off is the toolbar toggle; this tab chooses and configures the route)
        HttpRadio.IsChecked = !_settings.IsOpenVpnOutbound;
        OpenVpnRadio.IsChecked = _settings.IsOpenVpnOutbound;
        UrlBox.Text = _settings.OutboundUrl;
        HttpUserBox.Text = _settings.OutboundUsername;
        HttpPasswordBox.Password = _settings.OutboundPassword;
        OpenVpnConfigBox.Text = _settings.OpenVpnConfigPath;
        OpenVpnUserBox.Text = _settings.OpenVpnUsername;
        OpenVpnPasswordBox.Password = _settings.OpenVpnPassword;
        OutboundBypassBox.Text = _settings.OutboundBypass;

        // User-Agent
        UserAgentCustomBox.Text = _settings.UserAgentCustom;
        PresetList.ItemsSource = UserAgents.Presets.Where(p => p.Value.Length > 0).ToList();

        // System Proxy, Scripts, mitmdump, GUI
        BypassBox.Text = _settings.ProxyBypass;
        ScriptsBox.Text = _settings.Scripts;
        MitmdumpPathBox.Text = _settings.MitmdumpPath;
        var detected = MitmLocator.FindMitmdump(null);
        DetectedPathText.Text = detected is null
            ? "Detected automatically when empty (currently: not found)"
            : $"Detected automatically when empty (currently: {detected})";
        ExtraArgsBox.Text = _settings.ExtraArgs;
        BodyLimitBox.Text = _settings.BodyLimitKb.ToString(CultureInfo.InvariantCulture);
        MaxFlowsBox.Text = _settings.MaxFlows.ToString(CultureInfo.InvariantCulture);
        ThemeBox.SelectedItem = ThemeBox.Items.Cast<ComboBoxItem>()
            .FirstOrDefault(i => (string)i.Tag == _settings.Theme) ?? ThemeBox.Items[0];

        UpdateModeHint();
        UpdateOutboundPanels();
        if (tab is not null && Tabs.Items.OfType<TabItem>().FirstOrDefault(t => (string)t.Header == tab) is { } item)
            Tabs.SelectedItem = item;
    }

    /// <summary>The edited settings (valid after DialogResult == true).</summary>
    public AppSettings Result => _settings;

    // ------------------------------------------------------------------ Proxy tab

    private string SelectedMode => (ModeBox.SelectedItem as ComboBoxItem)?.Content as string ?? "regular";

    private void Mode_Changed(object sender, SelectionChangedEventArgs e) => UpdateModeHint();

    private void UpdateModeHint()
    {
        if (ModeHint is null) return;
        var (hint, argEnabled) = SelectedMode switch
        {
            "upstream" => ("Upstream proxy URL (required), e.g. http://proxy.example.com:3128", true),
            "reverse" => ("Target URL (required), e.g. https://api.example.com", true),
            "local" => ("Process names (comma-separated; empty = all processes), e.g. chrome,curl. Requires administrator rights", true),
            "socks5" => ("Listens as a SOCKS5 proxy", false),
            "wireguard" => ("Listens as a WireGuard server (UDP). Get the client configuration from \"WireGuard Config\" in the toolbar. Optional argument: key file path", true),
            "transparent" => ("Transparent proxy. On Windows, local mode is usually used instead", false),
            _ => ("Standard HTTP(S) proxy. Set this address as the proxy in your browser or tools", false),
        };
        ModeHint.Text = hint;
        ModeArgBox.IsEnabled = argEnabled;
    }

    // ------------------------------------------------------------------ Outbound tab

    private bool OpenVpnSelected => OpenVpnRadio.IsChecked == true;

    private void OutboundType_Checked(object sender, RoutedEventArgs e) => UpdateOutboundPanels();

    private void UpdateOutboundPanels()
    {
        if (OpenVpnPanel is null || HttpPanel is null) return;
        OpenVpnPanel.Visibility = OpenVpnSelected ? Visibility.Visible : Visibility.Collapsed;
        HttpPanel.Visibility = OpenVpnSelected ? Visibility.Collapsed : Visibility.Visible;
    }

    private void BrowseOpenVpn_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Select an OpenVPN configuration",
            Filter = "OpenVPN configuration (*.ovpn;*.conf)|*.ovpn;*.conf|All files (*.*)|*.*",
        };
        if (dialog.ShowDialog(this) == true)
            OpenVpnConfigBox.Text = dialog.FileName;
    }

    private static bool IsValidProxyUrl(string url)
    {
        if (!url.Contains("://", StringComparison.Ordinal))
            url = "http://" + url;
        return Uri.TryCreate(url, UriKind.Absolute, out var uri)
               && uri.Scheme is "http" or "https"
               && uri.Host.Length > 0
               && uri.UserInfo.Length == 0 // credentials go into the user name / password boxes
               && (uri.AbsolutePath is "" or "/");
    }

    /// <summary>Checks that the .ovpn file can be used by the built-in client; null when it can.</summary>
    private static string? CheckOpenVpnConfig(string path, string username)
    {
        if (!File.Exists(path)) return "OpenVPN configuration not found: " + path;
        OvpnConfig config;
        try
        {
            config = OvpnConfig.Parse(File.ReadAllText(path));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or OpenVpnException)
        {
            return "Cannot read the OpenVPN configuration: " + ex.Message;
        }
        var problems = config.Validate().ToList();
        if (problems.Count > 0) return "This OpenVPN configuration cannot be used: " + string.Join("; ", problems);
        if (config.AuthUserPass && username.Length == 0) return "This OpenVPN configuration needs a user name and password";
        return null;
    }

    // ------------------------------------------------------------------ Scripts / mitmdump tabs

    private void Browse_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Select mitmdump.exe",
            Filter = "mitmdump.exe|mitmdump.exe|Programs (*.exe)|*.exe",
        };
        if (dialog.ShowDialog(this) == true)
            MitmdumpPathBox.Text = dialog.FileName;
    }

    private void AddScript_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Select Python Scripts",
            Filter = "Python scripts (*.py)|*.py|All files (*.*)|*.*",
            Multiselect = true,
        };
        if (dialog.ShowDialog(this) == true)
            AppendScripts(dialog.FileNames);
    }

    private void CreateSampleScript_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new SaveFileDialog
        {
            Title = "Save Sample Script",
            Filter = "Python scripts (*.py)|*.py",
            DefaultExt = ".py",
            FileName = "my_addon.py",
            InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
        };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            File.WriteAllBytes(dialog.FileName, MitmLocator.ReadResource("sample_addon.py"));
        }
        catch (Exception ex)
        {
            ErrorText.Text = "Cannot write the sample: " + ex.Message;
            return;
        }
        AppendScripts([dialog.FileName]);
        if (MessageBox.Show(this, $"Created the sample and added it to the list.\n{dialog.FileName}\n\nOpen it in Notepad?",
                "Sample Script", MessageBoxButton.YesNo, MessageBoxImage.Information) == MessageBoxResult.Yes)
        {
            Process.Start(new ProcessStartInfo("notepad.exe") { ArgumentList = { dialog.FileName } });
        }
    }

    private void AppendScripts(IEnumerable<string> paths)
    {
        var text = ScriptsBox.Text.TrimEnd();
        foreach (var path in paths)
        {
            if (text.Split('\n').Any(l => string.Equals(l.Trim(), path, StringComparison.OrdinalIgnoreCase)))
                continue;
            text += (text.Length > 0 ? Environment.NewLine : "") + path;
        }
        ScriptsBox.Text = text;
    }

    // ------------------------------------------------------------------ OK

    /// <summary>Shows the problem on its tab.</summary>
    private void Fail(TabItem tab, string message)
    {
        Tabs.SelectedItem = tab;
        ErrorText.Text = message;
    }

    private void Ok_Click(object sender, RoutedEventArgs e)
    {
        ErrorText.Text = "";

        // Proxy
        if (!int.TryParse(ListenPortBox.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var port) ||
            port is < 1 or > 65535)
        {
            Fail(ProxyTab, "The port must be a number from 1 to 65535");
            return;
        }
        var mode = SelectedMode;
        var modeArg = ModeArgBox.IsEnabled ? ModeArgBox.Text.Trim() : "";
        if (mode is "upstream" or "reverse" && modeArg.Length == 0)
        {
            Fail(ProxyTab, $"{mode} mode requires a URL");
            return;
        }

        // Outbound: while the route is on (toolbar), it must stay usable - otherwise connections would go out directly
        bool outboundOn = _settings.OutboundEnabled;
        bool openVpn = OpenVpnSelected;
        var url = UrlBox.Text.Trim();
        var configPath = OpenVpnConfigBox.Text.Trim().Trim('"');
        if (!openVpn && url.Length > 0 && !IsValidProxyUrl(url))
        {
            Fail(OutboundTab, "The proxy URL must look like http://host:port (http or https only; put the user name and password in the boxes below, not in the URL)");
            return;
        }
        if (outboundOn && !openVpn && url.Length == 0)
        {
            Fail(OutboundTab, "Enter the proxy URL (the outbound route is on — turn it off in the toolbar to leave it empty)");
            return;
        }
        if (outboundOn && openVpn && configPath.Length == 0)
        {
            Fail(OutboundTab, "Select the OpenVPN configuration (.ovpn) (the outbound route is on — turn it off in the toolbar to leave it empty)");
            return;
        }
        if (openVpn && configPath.Length > 0 && CheckOpenVpnConfig(configPath, OpenVpnUserBox.Text.Trim()) is { } problem)
        {
            Fail(OutboundTab, problem);
            return;
        }

        // User-Agent
        var customUserAgent = UserAgentCustomBox.Text.Trim();
        if (!UserAgents.IsValid(customUserAgent))
        {
            Fail(UserAgentTab, "The User-Agent must be a single line");
            return;
        }

        // Scripts
        var scripts = new AppSettings { Scripts = ScriptsBox.Text }.ScriptList();
        if (scripts.FirstOrDefault(s => !File.Exists(s)) is { } missing)
        {
            Fail(ScriptsTab, "Script not found: " + missing);
            return;
        }

        // mitmdump
        var path = MitmdumpPathBox.Text.Trim();
        if (path.Length > 0 && MitmLocator.FindMitmdump(path) is null)
        {
            Fail(MitmdumpTab, "The specified mitmdump.exe was not found");
            return;
        }

        // GUI
        if (!int.TryParse(BodyLimitBox.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var limit) ||
            limit > 1024 * 1024)
        {
            Fail(GuiTab, "The max body size must be from 0 to 1048576 KB");
            return;
        }
        if (!int.TryParse(MaxFlowsBox.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var maxFlows) ||
            maxFlows is < 100 or > 1_000_000)
        {
            Fail(GuiTab, "The max number of flows must be from 100 to 1000000");
            return;
        }

        _settings.ListenHost = ListenHostBox.Text.Trim();
        _settings.ListenPort = port;
        _settings.Mode = mode;
        _settings.ModeArgument = modeArg;
        _settings.SslInsecure = SslInsecureBox.IsChecked == true;
        _settings.IgnoreHosts = IgnoreHostsBox.Text.Trim();

        _settings.OutboundType = openVpn ? "openvpn" : "http";
        _settings.OutboundUrl = url;
        _settings.OutboundUsername = HttpUserBox.Text.Trim();
        if (HttpPasswordBox.Password != _settings.OutboundPassword)
            _settings.OutboundPassword = HttpPasswordBox.Password;
        _settings.OpenVpnConfigPath = configPath;
        _settings.OpenVpnUsername = OpenVpnUserBox.Text.Trim();
        if (OpenVpnPasswordBox.Password != _settings.OpenVpnPassword)
            _settings.OpenVpnPassword = OpenVpnPasswordBox.Password;
        _settings.OutboundBypass = OutboundBypassBox.Text.Trim();

        _settings.UserAgentCustom = customUserAgent;
        _settings.ProxyBypass = BypassBox.Text.Trim();
        _settings.Scripts = ScriptsBox.Text.Trim();
        _settings.MitmdumpPath = path;
        _settings.ExtraArgs = ExtraArgsBox.Text.Trim();
        _settings.BodyLimitKb = limit;
        _settings.MaxFlows = maxFlows;
        _settings.Theme = (ThemeBox.SelectedItem as ComboBoxItem)?.Tag as string ?? "System";
        DialogResult = true;
    }

    /// <summary>True when an outbound setting changed (applied live, no restart).</summary>
    public static bool OutboundChanged(AppSettings a, AppSettings b) =>
        a.OutboundEnabled != b.OutboundEnabled || a.OutboundType != b.OutboundType || a.OutboundUrl != b.OutboundUrl ||
        a.OutboundUsername != b.OutboundUsername || a.OutboundPasswordProtected != b.OutboundPasswordProtected ||
        a.OutboundBypass != b.OutboundBypass || a.OpenVpnConfigPath != b.OpenVpnConfigPath ||
        a.OpenVpnUsername != b.OpenVpnUsername || a.OpenVpnPasswordProtected != b.OpenVpnPasswordProtected;

    /// <summary>True when a change requires restarting mitmdump.</summary>
    public static bool NeedsBackendRestart(AppSettings a, AppSettings b) =>
        a.MitmdumpPath != b.MitmdumpPath || a.ListenHost != b.ListenHost || a.ListenPort != b.ListenPort ||
        a.Mode != b.Mode || a.ModeArgument != b.ModeArgument || a.SslInsecure != b.SslInsecure ||
        a.IgnoreHosts != b.IgnoreHosts || a.ExtraArgs != b.ExtraArgs || a.Scripts != b.Scripts ||
        a.BodyLimitKb != b.BodyLimitKb ||
        a.MaxFlows != b.MaxFlows;
}
