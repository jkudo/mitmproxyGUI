using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using MitmproxyGui.Backend;
using MitmproxyGui.Services;

namespace MitmproxyGui.Views;

public partial class SettingsWindow : Window
{
    private readonly AppSettings _settings;

    public SettingsWindow(AppSettings current)
    {
        InitializeComponent();
        _settings = current.Clone();

        MitmdumpPathBox.Text = _settings.MitmdumpPath;
        var detected = MitmLocator.FindMitmdump(null);
        DetectedPathText.Text = detected is null
            ? "Detected automatically when empty (currently: not found)"
            : $"Detected automatically when empty (currently: {detected})";

        ListenHostBox.Text = _settings.ListenHost;
        ListenPortBox.Text = _settings.ListenPort.ToString(CultureInfo.InvariantCulture);
        ModeBox.SelectedItem = ModeBox.Items.Cast<ComboBoxItem>()
            .FirstOrDefault(i => (string)i.Content == _settings.Mode) ?? ModeBox.Items[0];
        ModeArgBox.Text = _settings.ModeArgument;
        SslInsecureBox.IsChecked = _settings.SslInsecure;
        IgnoreHostsBox.Text = _settings.IgnoreHosts;
        ExtraArgsBox.Text = _settings.ExtraArgs;
        ScriptsBox.Text = _settings.Scripts;
        BodyLimitBox.Text = _settings.BodyLimitKb.ToString(CultureInfo.InvariantCulture);
        MaxFlowsBox.Text = _settings.MaxFlows.ToString(CultureInfo.InvariantCulture);
        ThemeBox.SelectedItem = ThemeBox.Items.Cast<ComboBoxItem>()
            .FirstOrDefault(i => (string)i.Tag == _settings.Theme) ?? ThemeBox.Items[0];
        BypassBox.Text = _settings.ProxyBypass;
        UpdateModeHint();
    }

    /// <summary>The edited settings (valid after DialogResult == true).</summary>
    public AppSettings Result => _settings;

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

    private void Ok_Click(object sender, RoutedEventArgs e)
    {
        ErrorText.Text = "";
        if (!int.TryParse(ListenPortBox.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var port) ||
            port is < 1 or > 65535)
        {
            ErrorText.Text = "The port must be a number from 1 to 65535";
            return;
        }
        if (!int.TryParse(BodyLimitBox.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var limit) ||
            limit > 1024 * 1024)
        {
            ErrorText.Text = "The max body size must be from 0 to 1048576 KB";
            return;
        }
        if (!int.TryParse(MaxFlowsBox.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var maxFlows) ||
            maxFlows is < 100 or > 1_000_000)
        {
            ErrorText.Text = "The max number of flows must be from 100 to 1000000";
            return;
        }
        var mode = SelectedMode;
        var modeArg = ModeArgBox.IsEnabled ? ModeArgBox.Text.Trim() : "";
        if (mode is "upstream" or "reverse" && modeArg.Length == 0)
        {
            ErrorText.Text = $"{mode} mode requires a URL";
            return;
        }
        var path = MitmdumpPathBox.Text.Trim();
        if (path.Length > 0 && MitmLocator.FindMitmdump(path) is null)
        {
            ErrorText.Text = "The specified mitmdump.exe was not found";
            return;
        }
        var scripts = new AppSettings { Scripts = ScriptsBox.Text }.ScriptList();
        if (scripts.FirstOrDefault(s => !File.Exists(s)) is { } missing)
        {
            ErrorText.Text = "Script not found: " + missing;
            return;
        }

        _settings.MitmdumpPath = path;
        _settings.ListenHost = ListenHostBox.Text.Trim();
        _settings.ListenPort = port;
        _settings.Mode = mode;
        _settings.ModeArgument = modeArg;
        _settings.SslInsecure = SslInsecureBox.IsChecked == true;
        _settings.IgnoreHosts = IgnoreHostsBox.Text.Trim();
        _settings.ExtraArgs = ExtraArgsBox.Text.Trim();
        _settings.Scripts = ScriptsBox.Text.Trim();
        _settings.BodyLimitKb = limit;
        _settings.MaxFlows = maxFlows;
        _settings.Theme = (ThemeBox.SelectedItem as ComboBoxItem)?.Tag as string ?? "System";
        _settings.ProxyBypass = BypassBox.Text.Trim();
        DialogResult = true;
    }

    /// <summary>True when a change requires restarting mitmdump.</summary>
    public static bool NeedsBackendRestart(AppSettings a, AppSettings b) =>
        a.MitmdumpPath != b.MitmdumpPath || a.ListenHost != b.ListenHost || a.ListenPort != b.ListenPort ||
        a.Mode != b.Mode || a.ModeArgument != b.ModeArgument || a.SslInsecure != b.SslInsecure ||
        a.IgnoreHosts != b.IgnoreHosts || a.ExtraArgs != b.ExtraArgs || a.Scripts != b.Scripts ||
        a.BodyLimitKb != b.BodyLimitKb ||
        a.MaxFlows != b.MaxFlows;
}
