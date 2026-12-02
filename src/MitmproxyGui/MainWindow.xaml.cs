using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using Microsoft.Win32;
using MitmproxyGui.Backend;
using MitmproxyGui.Services;
using MitmproxyGui.ViewModels;
using MitmproxyGui.Views;

namespace MitmproxyGui;

public partial class MainWindow : Window
{
    private const int MaxLogChars = 400_000;
    private const string FlowFileFilter = "mitmproxy flow files (*.mitm;*.flows;*.flow)|*.mitm;*.flows;*.flow|All files (*.*)|*.*";

    private readonly MainViewModel _vm;
    private int _logLength;
    private bool _closeConfirmed;
    private bool _closing;

    public MainWindow(MainViewModel viewModel)
    {
        InitializeComponent();
        _vm = viewModel;
        DataContext = viewModel;
        RestorePlacement();

        _vm.LogLines += OnLogLines;
        _vm.NewestFlowAdded += flow => FlowGrid.ScrollIntoView(flow);
        _vm.ErrorOccurred += (title, message) =>
            MessageBox.Show(this, message, title, MessageBoxButton.OK, MessageBoxImage.Error);
        _vm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(MainViewModel.ShowLog))
                UpdateLogVisibility();
        };

        Loaded += OnLoaded;
        Closing += OnClosing;
        PreviewKeyDown += OnWindowPreviewKeyDown;
        // default button = No: Enter / closing the dialog must never confirm a risky action
        _vm.Confirm = (title, message) =>
            MessageBox.Show(this, message, title, MessageBoxButton.YesNo, MessageBoxImage.Warning,
                MessageBoxResult.No) == MessageBoxResult.Yes;
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        UpdateLogVisibility();
        await _vm.InitializeAsync();
        ShowCertificateHint();
    }

    private void ShowCertificateHint()
    {
        try
        {
            using var ca = CertificateManager.LoadCa();
            if (ca is not null && !CertificateManager.IsTrusted(ca))
            {
                _vm.StatusMessage = "Tip: to decrypt HTTPS, run Tools → Install CA Certificate";
            }
        }
        catch (Exception)
        {
            // hint only
        }
    }

    // ------------------------------------------------------------------
    // window state
    // ------------------------------------------------------------------

    private void RestorePlacement()
    {
        var s = _vm.Settings;
        var work = SystemParameters.WorkArea;
        Width = Math.Min(s.WindowWidth, Math.Max(MinWidth, work.Width));
        Height = Math.Min(s.WindowHeight, Math.Max(MinHeight, work.Height));
        if (!double.IsNaN(s.WindowLeft) && !double.IsNaN(s.WindowTop) &&
            s.WindowLeft >= SystemParameters.VirtualScreenLeft - 50 &&
            s.WindowTop >= SystemParameters.VirtualScreenTop - 50 &&
            s.WindowLeft < SystemParameters.VirtualScreenLeft + SystemParameters.VirtualScreenWidth - 100 &&
            s.WindowTop < SystemParameters.VirtualScreenTop + SystemParameters.VirtualScreenHeight - 100)
        {
            WindowStartupLocation = WindowStartupLocation.Manual;
            Left = s.WindowLeft;
            Top = s.WindowTop;
        }
        else
        {
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
        }
        if (s.WindowMaximized)
            WindowState = WindowState.Maximized;
        var ratio = double.IsFinite(s.DetailsRatio) ? Math.Clamp(s.DetailsRatio, 0.2, 0.8) : 0.42;
        ListColumn.Width = new GridLength(1 - ratio, GridUnitType.Star);
        DetailsColumn.Width = new GridLength(ratio, GridUnitType.Star);
    }

    private void SavePlacement()
    {
        var s = _vm.Settings;
        var bounds = WindowState == WindowState.Normal ? new Rect(Left, Top, Width, Height) : RestoreBounds;
        if (!bounds.IsEmpty)
        {
            s.WindowLeft = bounds.Left;
            s.WindowTop = bounds.Top;
            s.WindowWidth = bounds.Width;
            s.WindowHeight = bounds.Height;
        }
        s.WindowMaximized = WindowState == WindowState.Maximized;
        var total = ListColumn.ActualWidth + DetailsColumn.ActualWidth;
        if (total > 0)
            s.DetailsRatio = DetailsColumn.ActualWidth / total;
        if (_vm.ShowLog && LogRow.ActualHeight > 0)
            s.LogHeight = LogRow.ActualHeight;
    }

    private void UpdateLogVisibility()
    {
        if (_vm.ShowLog)
        {
            LogPanel.Visibility = Visibility.Visible;
            LogSplitter.Visibility = Visibility.Visible;
            LogRow.Height = new GridLength(Math.Max(60, _vm.Settings.LogHeight));
        }
        else
        {
            if (LogRow.ActualHeight > 0)
                _vm.Settings.LogHeight = LogRow.ActualHeight;
            LogPanel.Visibility = Visibility.Collapsed;
            LogSplitter.Visibility = Visibility.Collapsed;
            LogRow.Height = new GridLength(0);
        }
    }

    private async void OnClosing(object? sender, CancelEventArgs e)
    {
        if (_closeConfirmed) return;
        e.Cancel = true;
        if (_closing) return;
        _closing = true;
        SavePlacement();
        IsEnabled = false;
        Title = "mitmproxy GUI — shutting down…";
        try
        {
            await _vm.ShutdownAsync();
        }
        catch (Exception)
        {
            _vm.EmergencyShutdown();
        }
        _closeConfirmed = true;
        Close();
    }

    // ------------------------------------------------------------------
    // log
    // ------------------------------------------------------------------

    private void OnLogLines(IReadOnlyList<string> lines)
    {
        var atEnd = LogBox.VerticalOffset + LogBox.ViewportHeight >= LogBox.ExtentHeight - 4;
        var text = string.Join("\n", lines) + "\n";
        LogBox.AppendText(text);
        _logLength += text.Length;
        if (_logLength > MaxLogChars)
        {
            var all = LogBox.Text;
            var cut = all.IndexOf('\n', all.Length - MaxLogChars * 3 / 4);
            LogBox.Text = cut >= 0 ? all[(cut + 1)..] : "";
            _logLength = LogBox.Text.Length;
            atEnd = true;
        }
        if (atEnd)
            LogBox.ScrollToEnd();
    }

    private void ClearLog_Click(object sender, RoutedEventArgs e)
    {
        LogBox.Clear();
        _logLength = 0;
    }

    // ------------------------------------------------------------------
    // keyboard
    // ------------------------------------------------------------------

    private void OnWindowPreviewKeyDown(object sender, KeyEventArgs e)
    {
        var mods = Keyboard.Modifiers;
        if (e.Key == Key.F5 && mods == ModifierKeys.None)
        {
            if (_vm.CanStart) _ = _vm.StartProxyAsync();
            e.Handled = true;
        }
        else if (e.Key == Key.F5 && mods == ModifierKeys.Shift)
        {
            if (_vm.CanStop) _ = _vm.StopProxyAsync();
            e.Handled = true;
        }
        else if (mods == ModifierKeys.Control)
        {
            switch (e.Key)
            {
                case Key.F:
                    FilterBox.Focus();
                    FilterBox.SelectAll();
                    e.Handled = true;
                    break;
                case Key.O:
                    Open_Click(this, e);
                    e.Handled = true;
                    break;
                case Key.S:
                    SaveAll_Click(this, e);
                    e.Handled = true;
                    break;
                case Key.L:
                    Clear_Click(this, e);
                    e.Handled = true;
                    break;
                case Key.OemComma:
                    Settings_Click(this, e);
                    e.Handled = true;
                    break;
            }
        }
    }

    private void FlowGrid_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        var mods = Keyboard.Modifiers;
        if (mods is not (ModifierKeys.None or ModifierKeys.Shift)) return;
        var shift = mods == ModifierKeys.Shift;
        switch (e.Key)
        {
            case Key.Delete or Key.D when !shift:
                Delete_Click(this, e);
                break;
            case Key.A:
                if (shift) _ = _vm.RunActionAsync(_vm.ResumeAllAsync);
                else ResumeSelected_Click(this, e);
                break;
            case Key.X when !shift:
                Kill_Click(this, e);
                break;
            case Key.R:
                if (shift) EditReplay_Click(this, e);
                else Replay_Click(this, e);
                break;
            case Key.E when !shift:
                if (_vm.SelectedFlow?.Intercepted == true) EditResume_Click(this, e);
                else EditReplay_Click(this, e);
                break;
            default:
                return;
        }
        e.Handled = true;
    }

    private void ModeArgBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            ModeArgBox.GetBindingExpression(TextBox.TextProperty)?.UpdateSource();
            e.Handled = true;
        }
        else if (e.Key == Key.Escape)
        {
            ModeArgBox.GetBindingExpression(TextBox.TextProperty)?.UpdateTarget();
            e.Handled = true;
        }
    }

    private void FilterBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            _vm.FilterText = "";
            _vm.ApplyFilterNow();
            FlowGrid.Focus();
            e.Handled = true;
        }
        else if (e.Key == Key.Enter)
        {
            _vm.ApplyFilterNow();
            e.Handled = true;
        }
    }

    private void FlowGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (_vm.SelectedFlow?.Intercepted == true)
            EditResume_Click(sender, e);
    }

    private void FlowGrid_ContextMenuOpening(object sender, ContextMenuEventArgs e)
    {
        var selected = SelectedFlows();
        var any = selected.Count > 0;
        CtxResume.IsEnabled = selected.Any(f => f.Intercepted);
        CtxEditResume.IsEnabled = selected.Count == 1 && selected[0].Intercepted;
        CtxKill.IsEnabled = selected.Any(f => f.Live && f.Error is null);
        CtxReplay.IsEnabled = any;
        CtxEditReplay.IsEnabled = selected.Count == 1;
        CtxCopyResponse.IsEnabled = selected.Count == 1 && selected[0].Response is not null;
        CtxBlockUrl.IsEnabled = selected.Count == 1 && BlockRuleForUrl(selected[0]) is not null;
        CtxBlockHost.IsEnabled = selected.Count == 1 && HostOf(selected[0]) is not null;
    }

    // ------------------------------------------------------------------
    // flow actions
    // ------------------------------------------------------------------

    private List<FlowItem> SelectedFlows() => FlowGrid.SelectedItems.OfType<FlowItem>().ToList();

    private FlowItem? FocusFlow => _vm.SelectedFlow ?? SelectedFlows().FirstOrDefault();

    private void ResumeSelected_Click(object sender, RoutedEventArgs e)
    {
        var flows = SelectedFlows().Where(f => f.Intercepted).ToList();
        if (flows.Count == 0 && _vm.SelectedFlow is { Intercepted: true } current)
            flows.Add(current);
        if (flows.Count == 0) return;
        _ = _vm.RunActionAsync(async () =>
        {
            foreach (var flow in flows)
                await _vm.ResumeAsync(flow);
        });
    }

    private void EditResume_Click(object sender, RoutedEventArgs e)
    {
        var flow = FocusFlow;
        if (flow is null) return;
        if (!flow.Intercepted || flow.Request is null)
        {
            _vm.StatusMessage = "Select an intercepted flow";
            return;
        }
        if (flow.IsResponseIntercepted)
        {
            var edit = EditMessageWindow.EditResponse(this, flow.Response!,
                $"Edit Response and Resume — {flow.Method} {flow.UrlText}", "Resume");
            if (edit is not null)
                _ = _vm.RunActionAsync(() => _vm.ResumeAsync(flow, response: edit));
        }
        else
        {
            var edit = EditMessageWindow.EditRequest(this, flow.Request,
                "Edit Request and Resume", "Resume");
            if (edit is not null)
                _ = _vm.RunActionAsync(() => _vm.ResumeAsync(flow, request: edit));
        }
    }

    private void Kill_Click(object sender, RoutedEventArgs e)
    {
        var flows = SelectedFlows();
        if (flows.Count == 0 && _vm.SelectedFlow is { } current) flows.Add(current);
        if (flows.Count == 0) return;
        _ = _vm.RunActionAsync(() => _vm.KillAsync(flows));
    }

    private void Replay_Click(object sender, RoutedEventArgs e)
    {
        var flows = SelectedFlows();
        if (flows.Count == 0) return;
        _ = _vm.RunActionAsync(() => _vm.ReplayAsync(flows));
    }

    private void EditReplay_Click(object sender, RoutedEventArgs e)
    {
        var flow = FocusFlow;
        if (flow?.Request is null) return;
        var edit = EditMessageWindow.EditRequest(this, flow.Request, "Edit Request and Replay", "Replay");
        if (edit is not null)
            _ = _vm.RunActionAsync(() => _vm.ReplayAsync([flow], edit));
    }

    private void Delete_Click(object sender, RoutedEventArgs e)
    {
        var flows = SelectedFlows();
        if (flows.Count == 0) return;
        var index = FlowGrid.SelectedIndex;
        _ = _vm.RunActionAsync(async () =>
        {
            var task = _vm.DeleteAsync(flows);
            // keep the keyboard position in the list
            if (FlowGrid.Items.Count > 0)
            {
                FlowGrid.SelectedIndex = Math.Clamp(index, 0, FlowGrid.Items.Count - 1);
                FlowGrid.ScrollIntoView(FlowGrid.SelectedItem);
            }
            await task;
        });
    }

    private void Clear_Click(object sender, RoutedEventArgs e)
    {
        if (_vm.TotalCount == 0) return;
        if (MessageBox.Show(this, $"Delete all {_vm.TotalCount} flows?", "Clear",
                MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK)
            return;
        _ = _vm.RunActionAsync(_vm.ClearAsync);
    }

    // ------------------------------------------------------------------
    // clipboard
    // ------------------------------------------------------------------

    private void SetClipboard(string text, string what)
    {
        try
        {
            Clipboard.SetText(text);
            _vm.StatusMessage = "Copied " + what;
        }
        catch (System.Runtime.InteropServices.COMException)
        {
            _vm.StatusMessage = "Cannot access the clipboard";
        }
    }

    private void CopyUrl_Click(object sender, RoutedEventArgs e)
    {
        var flows = SelectedFlows();
        if (flows.Count > 0)
            SetClipboard(string.Join(Environment.NewLine, flows.Select(f => f.UrlText)), "URL");
    }

    private void CopyCurl_Click(object sender, RoutedEventArgs e)
    {
        if (FocusFlow?.Request is { } req)
            SetClipboard(HttpFormat.ToCurl(req), "cURL command");
    }

    private void CopyRawRequest_Click(object sender, RoutedEventArgs e)
    {
        if (FocusFlow?.Request is { } req)
            SetClipboard(HttpFormat.RawRequest(req), "raw request");
    }

    private void CopyRawResponse_Click(object sender, RoutedEventArgs e)
    {
        if (FocusFlow?.Response is { } resp)
            SetClipboard(HttpFormat.RawResponse(resp), "raw response");
    }

    // ------------------------------------------------------------------
    // files
    // ------------------------------------------------------------------

    private bool EnsureBackend()
    {
        if (_vm.IsBackendReady) return true;
        MessageBox.Show(this, "mitmdump (the backend) is not running. Check the location of mitmdump.exe in Settings.",
            "mitmproxy GUI", MessageBoxButton.OK, MessageBoxImage.Warning);
        return false;
    }

    private void Open_Click(object sender, RoutedEventArgs e)
    {
        if (!EnsureBackend()) return;
        var dialog = new OpenFileDialog { Title = "Open Flow File", Filter = FlowFileFilter };
        if (dialog.ShowDialog(this) != true) return;
        _ = _vm.RunActionAsync(() => _vm.OpenFlowsAsync(dialog.FileName));
    }

    private void SaveFlows(IReadOnlyList<FlowItem>? flows, string title)
    {
        if (!EnsureBackend()) return;
        if ((flows ?? _vm.Flows).Count == 0)
        {
            _vm.StatusMessage = "No flows to save";
            return;
        }
        var dialog = new SaveFileDialog
        {
            Title = title,
            Filter = FlowFileFilter,
            DefaultExt = ".mitm",
            FileName = $"flows-{DateTime.Now:yyyyMMdd-HHmmss}.mitm",
        };
        if (dialog.ShowDialog(this) != true) return;
        _ = _vm.RunActionAsync(() => _vm.SaveFlowsAsync(dialog.FileName, flows));
    }

    private void SaveAll_Click(object sender, RoutedEventArgs e) => SaveFlows(null, "Save All Flows");

    private void SaveVisible_Click(object sender, RoutedEventArgs e) => SaveFlows(_vm.VisibleFlows(), "Save Visible Flows");

    private void SaveSelected_Click(object sender, RoutedEventArgs e) => SaveFlows(SelectedFlows(), "Save Selected Flows");

    private void ExportHar(IReadOnlyList<FlowItem> flows)
    {
        if (flows.Count == 0)
        {
            _vm.StatusMessage = "No flows to export";
            return;
        }
        var dialog = new SaveFileDialog
        {
            Title = "Export as HAR",
            Filter = "HTTP Archive (*.har)|*.har|All files (*.*)|*.*",
            DefaultExt = ".har",
            FileName = $"flows-{DateTime.Now:yyyyMMdd-HHmmss}.har",
        };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            _vm.ExportHar(dialog.FileName, flows);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Export failed", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void ExportHarVisible_Click(object sender, RoutedEventArgs e) => ExportHar(_vm.VisibleFlows());

    private void ExportHarSelected_Click(object sender, RoutedEventArgs e) => ExportHar(SelectedFlows());

    private void Exit_Click(object sender, RoutedEventArgs e) => Close();

    // ------------------------------------------------------------------
    // settings
    // ------------------------------------------------------------------

    private async void Settings_Click(object sender, RoutedEventArgs e) => await ShowSettingsAsync(null);

    /// <summary>Outbound → Outbound Settings…: the Settings window on its Outbound tab.</summary>
    private async void OutboundSettings_Click(object sender, RoutedEventArgs e) => await ShowSettingsAsync("Outbound");

    private async Task ShowSettingsAsync(string? tab)
    {
        var before = _vm.Settings.Clone();
        var dialog = new SettingsWindow(_vm.Settings, _vm, tab) { Owner = this };
        if (dialog.ShowDialog() != true) return;
        var after = dialog.Result;
        _vm.Settings.CopyEditableFrom(after);
        _vm.Settings.CopyOutboundFrom(after);
        _vm.NotifySettingsChanged();
        _vm.Settings.Save();
        if (before.Theme != after.Theme)
            App.ApplyTheme(after.Theme);
        if (SettingsWindow.NeedsBackendRestart(before, after) || !_vm.IsBackendReady)
            await _vm.RestartBackendAsync(confirmMode: before.Mode != after.Mode || before.ModeArgument != after.ModeArgument);
        // Applied live as well: the restart may not have happened (e.g. the local-mode
        // confirmation was declined), and sending the values twice is harmless.
        if (SettingsWindow.OutboundChanged(before, after))
            await _vm.ApplyOutboundAsync();
        if (before.UserAgentCustom != after.UserAgentCustom)
            await _vm.PushUserAgentAsync();
    }

    // ------------------------------------------------------------------
    // certificate
    // ------------------------------------------------------------------

    private void InstallCert_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            using var ca = CertificateManager.LoadCa();
            if (ca is null)
            {
                MessageBox.Show(this,
                    $"The CA certificate does not exist yet.\nmitmproxy creates it here when it runs for the first time:\n{CertificateManager.CaPemPath}",
                    "CA Certificate", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            if (CertificateManager.IsTrusted(ca))
            {
                MessageBox.Show(this, "The mitmproxy CA certificate is already trusted.", "CA Certificate",
                    MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            var answer = MessageBox.Show(this,
                "This installs the mitmproxy CA certificate into the current user's Trusted Root Certification Authorities.\n\n" +
                "Once it is trusted, mitmproxy on this PC can decrypt HTTPS traffic. " +
                "Never share the private key (~/.mitmproxy), and uninstall the certificate when you no longer need it.\n\n" +
                $"Thumbprint: {ca.Thumbprint}\n\nContinue? (Windows will ask for confirmation next)",
                "Install CA Certificate", MessageBoxButton.YesNo, MessageBoxImage.Warning);
            if (answer != MessageBoxResult.Yes) return;
            CertificateManager.Install(ca);
            if (CertificateManager.IsTrusted(ca))
            {
                MessageBox.Show(this,
                    "Installed. Restart your browser to apply it.\n\n" +
                    "Note: Firefox uses its own certificate store; import the certificate in Firefox's settings.",
                    "CA Certificate", MessageBoxButton.OK, MessageBoxImage.Information);
                _vm.StatusMessage = "CA certificate installed";
            }
        }
        catch (CryptographicException ex)
        {
            _vm.StatusMessage = "CA certificate installation cancelled: " + ex.Message;
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "CA Certificate", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void UninstallCert_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            using var ca = CertificateManager.LoadCa();
            if (ca is null)
            {
                MessageBox.Show(this, "The CA certificate file was not found.", "CA Certificate",
                    MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            if (MessageBox.Show(this, "Remove the mitmproxy CA certificate from the current user's trusted root certificates?",
                    "Uninstall CA Certificate", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
                return;
            var removed = CertificateManager.Uninstall(ca);
            _vm.StatusMessage = removed > 0 ? "CA certificate removed" : "The CA certificate was not installed";
        }
        catch (CryptographicException ex)
        {
            _vm.StatusMessage = "CA certificate removal cancelled: " + ex.Message;
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "CA Certificate", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    // ------------------------------------------------------------------
    // block list
    // ------------------------------------------------------------------

    private void BlockList_Click(object sender, RoutedEventArgs e) =>
        new BlockListWindow(_vm) { Owner = this }.ShowDialog();

    private void BlockUrl_Click(object sender, RoutedEventArgs e)
    {
        if (FocusFlow is { } flow && BlockRuleForUrl(flow) is { } rule)
            _ = _vm.RunActionAsync(() => _vm.AddBlockRuleAsync(rule));
    }

    private void BlockHost_Click(object sender, RoutedEventArgs e)
    {
        if (FocusFlow is { } flow && HostOf(flow) is { } host)
            _ = _vm.RunActionAsync(() => _vm.AddBlockRuleAsync(host));
    }

    /// <summary>scheme://host/path of the flow (any query string matches; "/" alone becomes an exact rule).</summary>
    private static string? BlockRuleForUrl(FlowItem flow)
    {
        if (flow.Request is null) return null;
        if (flow.Method == "CONNECT") return HostOf(flow);
        if (!Uri.TryCreate(flow.UrlText, UriKind.Absolute, out var uri)) return null;
        var rule = $"{uri.Scheme}://{uri.Authority}{uri.AbsolutePath}";
        return uri.AbsolutePath == "/" ? rule + "$" : rule;
    }

    private static string? HostOf(FlowItem flow) =>
        Uri.TryCreate(flow.UrlText, UriKind.Absolute, out var uri) && uri.Host.Length > 0
            ? uri.Host
            : flow.Request?.Host is { Length: > 0 } host ? host : null;

    private async void WireGuard_Click(object sender, RoutedEventArgs e)
    {
        var configs = await _vm.GetWireGuardConfigsAsync();
        if (configs.Count == 0)
        {
            MessageBox.Show(this,
                "No WireGuard configuration is available.\n\nSet the mode to \"wireguard\" in Settings and start the proxy " +
                "to generate the client configuration (keys and endpoint).",
                "WireGuard Client Configuration", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        new WireGuardWindow(configs) { Owner = this }.ShowDialog();
    }

    private void OpenCertFolder_Click(object sender, RoutedEventArgs e)
    {
        var dir = CertificateManager.ConfDir;
        if (!Directory.Exists(dir))
        {
            MessageBox.Show(this, $"The folder does not exist yet:\n{dir}", "Certificate Folder", MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }
        Process.Start(new ProcessStartInfo("explorer.exe") { ArgumentList = { dir }, UseShellExecute = false });
    }

    // ------------------------------------------------------------------
    // help
    // ------------------------------------------------------------------

    private void FilterHelp_Click(object sender, RoutedEventArgs e)
    {
        const string help =
            "Filter input is interpreted in three ways:\n" +
            "  • starts with \"py:\"  → Python expression\n" +
            "  • contains \"~\"       → mitmproxy filter expression\n" +
            "  • anything else       → substring match on URL, method, status and type\n" +
            "Intercept conditions accept Python and mitmproxy expressions as well.\n\n" +
            "■ Python expressions (py: …)\n" +
            "  Available names:\n" +
            "    flow  req / request  resp / response (None until received)\n" +
            "    method  host  path  url  status (None until received)  ctype  error\n" +
            "    req_text  resp_text (decoded body text)  re  json\n" +
            "  Examples:\n" +
            "    py: status and status >= 400\n" +
            "    py: method == \"POST\" and \"login\" in path\n" +
            "    py: \"json\" in ctype and json.loads(resp_text).get(\"error\")\n" +
            "    py: re.search(r\"token=\\w+\", url)\n" +
            "    py: len(resp.content) > 100_000\n" +
            "    py: req.headers.get(\"authorization\", \"\").startswith(\"Bearer\")\n" +
            "  Flows that raise an exception during evaluation do not match.\n\n" +
            "■ mitmproxy filter expressions\n" +
            "  ~d regex       domain\n" +
            "  ~u regex       URL\n" +
            "  ~m method      method (GET, POST, …)\n" +
            "  ~c code        response status code\n" +
            "  ~h regex       header (~hq request / ~hs response)\n" +
            "  ~b regex       body (~bq request / ~bs response)\n" +
            "  ~t regex       Content-Type (~tq / ~ts)\n" +
            "  ~q             request without a response\n" +
            "  ~s             has a response\n" +
            "  ~e             error\n" +
            "  ~websocket     WebSocket\n" +
            "  ~replay        replayed flow\n" +
            "  ~marked        marked flow\n\n" +
            "  !  not      &  and      |  or      ( )  grouping\n\n" +
            "Examples:\n" +
            "  ~d example.com & ~m POST\n" +
            "  ~c 404 | ~c 500\n" +
            "  ~t json & !~d google\n\n" +
            "To modify traffic with Python, register a mitmproxy addon (.py)\n" +
            "under Settings → Python scripts.";
        MessageBox.Show(this, help, "Filter Syntax", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void Shortcuts_Click(object sender, RoutedEventArgs e)
    {
        const string help =
            "General\n" +
            "  F5 / Shift+F5    Start / stop the proxy\n" +
            "  Ctrl+F           Focus the filter (Esc clears it)\n" +
            "  Ctrl+O / Ctrl+S  Open / save flow files\n" +
            "  Ctrl+L           Clear all\n" +
            "  Ctrl+,           Settings\n\n" +
            "Flow list (mitmproxy console style)\n" +
            "  A / Shift+A      Resume / resume all\n" +
            "  E                Edit (edit and resume when intercepted)\n" +
            "  X                Kill\n" +
            "  R / Shift+R      Replay / edit and replay\n" +
            "  D / Delete       Delete\n" +
            "  Ctrl+C           Copy the selected rows";
        MessageBox.Show(this, help, "Keyboard Shortcuts", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void About_Click(object sender, RoutedEventArgs e)
    {
        var version = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "?";
        var exe = MitmLocator.FindMitmdump(_vm.Settings.MitmdumpPath) ?? "(not found)";
        MessageBox.Show(this,
            $"mitmproxy GUI {version}\n\n" +
            $"mitmproxy: {(_vm.MitmVersion.Length > 0 ? _vm.MitmVersion : "-")}\n" +
            $"mitmdump: {exe}\n" +
            $"Data folder: {AppPaths.DataDir}\n" +
            $"Certificate folder: {CertificateManager.ConfDir}\n\n" +
            $".NET {Environment.Version}",
            "About mitmproxy GUI", MessageBoxButton.OK, MessageBoxImage.Information);
    }
}
