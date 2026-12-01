using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using MitmproxyGui.Services;

namespace MitmproxyGui.Views;

/// <summary>Shows / adapts / copies the WireGuard client configuration.</summary>
public partial class WireGuardWindow : Window
{
    private readonly IReadOnlyList<WireGuardClientConfig> _configs;
    private string _original = "";
    private bool _loading;

    public WireGuardWindow(IReadOnlyList<WireGuardClientConfig> configs)
    {
        InitializeComponent();
        _configs = configs;
        if (configs.Count > 1)
        {
            foreach (var c in configs)
                ConfigBox.Items.Add(c.Mode);
            ConfigBox.Visibility = Visibility.Visible;
        }
        Load(configs[0]);
        if (configs.Count > 1)
            ConfigBox.SelectedIndex = 0;
    }

    private void Load(WireGuardClientConfig config)
    {
        _loading = true;
        _original = config.Text;
        EndpointBox.Text = WireGuardConfigText.GetValue(_original, "Endpoint") ?? "";
        AllowedIpsBox.Text = WireGuardConfigText.GetValue(_original, "AllowedIPs") ?? "0.0.0.0/0";
        DnsBox.IsChecked = WireGuardConfigText.GetValue(_original, "DNS") is not null;
        DnsBox.IsEnabled = DnsBox.IsChecked == true;
        _loading = false;
        Render();
    }

    private string CurrentText(bool includeDns) =>
        WireGuardConfigText.Transform(_original, EndpointBox.Text, AllowedIpsBox.Text, includeDns);

    private void Render()
    {
        if (_loading) return;
        ConfText.Text = CurrentText(DnsBox.IsChecked == true);
        StatusText.Text = "";
    }

    private void Config_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (ConfigBox.SelectedIndex >= 0 && ConfigBox.SelectedIndex < _configs.Count)
            Load(_configs[ConfigBox.SelectedIndex]);
    }

    private void Option_Changed(object sender, RoutedEventArgs e) => Render();

    private void WslPreset_Click(object sender, RoutedEventArgs e)
    {
        var port = WireGuardConfigText.EndpointPort(_original) ?? "51820";
        _loading = true;
        EndpointBox.Text = "127.0.0.1:" + port;
        DnsBox.IsChecked = false;
        _loading = false;
        Render();
    }

    private void Reset_Click(object sender, RoutedEventArgs e) => Load(_configs[Math.Max(0, ConfigBox.SelectedIndex)]);

    private bool TrySetClipboard(string text)
    {
        try
        {
            Clipboard.SetText(text);
            return true;
        }
        catch (System.Runtime.InteropServices.COMException)
        {
            StatusText.Text = "Cannot access the clipboard";
            return false;
        }
    }

    private void Copy_Click(object sender, RoutedEventArgs e)
    {
        if (TrySetClipboard(ConfText.Text))
            StatusText.Text = "Configuration copied";
    }

    private void CopyWsl_Click(object sender, RoutedEventArgs e)
    {
        // wg-quick needs resolvconf for "DNS =", and WSL already has working DNS
        var commands = WireGuardConfigText.WslCommands(CurrentText(includeDns: false), CertificateManager.CaPemPath);
        if (TrySetClipboard(commands))
            StatusText.Text = "WSL commands copied — paste them into bash in WSL (DNS line excluded)";
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new SaveFileDialog
        {
            Title = "Save WireGuard Configuration",
            Filter = "WireGuard configuration (*.conf)|*.conf|All files (*.*)|*.*",
            DefaultExt = ".conf",
            FileName = "mitmproxy.conf",
        };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            File.WriteAllText(dialog.FileName, ConfText.Text.Replace("\n", Environment.NewLine));
            StatusText.Text = "Saved: " + dialog.FileName;
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Save failed", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }
}
