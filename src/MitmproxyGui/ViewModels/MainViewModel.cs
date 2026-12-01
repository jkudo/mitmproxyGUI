using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Threading;
using MitmproxyGui.Backend;
using MitmproxyGui.Services;

namespace MitmproxyGui.ViewModels;

public enum BackendState
{
    NotAvailable,
    Starting,
    Offline,
    Running,
    Stopping,
}

public sealed partial class MainViewModel : ObservableObject
{
    private enum FilterMode
    {
        None,
        Text,
        Expression,
        Invalid,
    }

    private sealed record OutputLine(string Text);

    private sealed record ProcessExit(int? Code);

    private const int RecentOutputLines = 40;

    private readonly ConcurrentQueue<(BackendSession Session, object Item)> _inbox = new();
    private readonly Dictionary<string, FlowItem> _byId = [];
    private readonly List<string> _pendingLog = [];
    private readonly LinkedList<string> _recentOutput = new();
    private readonly DispatcherTimer _pump;
    private readonly DispatcherTimer _filterDebounce;
    private readonly DispatcherTimer _interceptDebounce;
    private int _nextIndex = 1;

    private BackendSession? _session;
    private TaskCompletionSource<bool>? _helloTcs;
    private TaskCompletionSource<int?>? _exitTcs;
    private bool _shuttingDown;

    private BackendState _state = BackendState.NotAvailable;
    private bool _isBusy;
    private string _statusMessage = "Preparing…";
    private string _mitmVersion = "";
    private int _visibleCount;
    private int _interceptedCount;
    private FlowItem? _selectedFlow;
    private bool _systemProxyActive;

    private string _filterText = "";
    private string? _filterError;
    private FilterMode _filterMode = FilterMode.None;
    private string _filterNeedle = "";
    private int _filterVersion;
    private bool _backendHasViewFilter;

    private bool _interceptEnabled;
    private string _interceptFilter;
    private string? _interceptFilterError;
    private string? _blockListError;
    private string _runningMode = "";
    private string _runningListen = "";

    private List<string>? _wireGuardCapture;
    private string? _wireGuardConfFromLog;

    public MainViewModel(AppSettings settings)
    {
        Settings = settings;
        _interceptFilter = settings.InterceptFilter;

        FlowsView = new ListCollectionView(Flows) { Filter = FilterPredicate, IsLiveFiltering = true };
        FlowsView.LiveFilteringProperties.Add(nameof(FlowItem.ViewMatch));

        _pump = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(50) };
        _pump.Tick += (_, _) => Pump();
        _pump.Start();

        _filterDebounce = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(300) };
        _filterDebounce.Tick += (_, _) =>
        {
            _filterDebounce.Stop();
            _ = ApplyFilterAsync();
        };
        _interceptDebounce = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(500) };
        _interceptDebounce.Tick += (_, _) =>
        {
            _interceptDebounce.Stop();
            _ = PushInterceptAsync();
        };

        StartCommand = new RelayCommand(() => _ = StartProxyAsync(), () => CanStart);
        StopCommand = new RelayCommand(() => _ = StopProxyAsync(), () => CanStop);
        ResumeAllCommand = new RelayCommand(() => _ = RunActionAsync(ResumeAllAsync), () => InterceptedCount > 0);
    }

    // ------------------------------------------------------------------
    // events for the view
    // ------------------------------------------------------------------

    /// <summary>New log lines (already formatted).</summary>
    public event Action<IReadOnlyList<string>>? LogLines;

    /// <summary>The newest flow, raised after new flows were added (for auto scroll).</summary>
    public event Action<FlowItem>? NewestFlowAdded;

    /// <summary>An error that should be shown to the user (title, message).</summary>
    public event Action<string, string>? ErrorOccurred;

    // ------------------------------------------------------------------
    // bindable state
    // ------------------------------------------------------------------

    public AppSettings Settings { get; }
    public ObservableCollection<FlowItem> Flows { get; } = [];
    public ListCollectionView FlowsView { get; }

    public ICommand StartCommand { get; }
    public ICommand StopCommand { get; }
    public ICommand ResumeAllCommand { get; }

    public BackendState State
    {
        get => _state;
        private set
        {
            if (!SetProperty(ref _state, value)) return;
            OnPropertyChanged(nameof(StateText));
            OnPropertyChanged(nameof(IsProxyRunning));
            OnPropertyChanged(nameof(IsBackendReady));
            OnPropertyChanged(nameof(CanStart));
            OnPropertyChanged(nameof(CanStop));
            OnPropertyChanged(nameof(ListenText));
            OnPropertyChanged(nameof(WindowTitle));
            OnPropertyChanged(nameof(IsWireGuardActive));
            CommandManager.InvalidateRequerySuggested();
        }
    }

    /// <summary>The proxy runs in WireGuard mode (client configuration available).</summary>
    public bool IsWireGuardActive => State == BackendState.Running && _runningMode == "wireguard";

    // ------------------------------------------------------------------
    // proxy mode (selectable in the toolbar)
    // ------------------------------------------------------------------

    public static IReadOnlyList<string> AllModes { get; } =
        ["regular", "upstream", "reverse", "socks5", "local", "wireguard", "transparent"];

    public IReadOnlyList<string> Modes => AllModes;

    /// <summary>Raised when an action needs a yes/no answer (title, message) -> answer.</summary>
    public Func<string, string, bool>? Confirm { get; set; }

    public string Mode
    {
        get => Settings.Mode.Trim();
        set
        {
            value = string.IsNullOrWhiteSpace(value) ? "regular" : value.Trim();
            if (Settings.Mode.Trim() == value) return;
            var previousMode = Settings.Mode;
            var previousArgument = Settings.ModeArgument;
            Settings.SwitchMode(value);
            OnModeEdited(previousMode, previousArgument);
        }
    }

    public string ModeArgument
    {
        get => Settings.ModeArgument;
        set
        {
            value = (value ?? "").Trim();
            if (Settings.ModeArgument == value) return;
            var previous = Settings.ModeArgument;
            Settings.ModeArgument = value;
            OnModeEdited(Settings.Mode, previous);
        }
    }

    /// <summary>
    /// Mode or argument edited in the toolbar. While the proxy runs the change is applied
    /// (restart) - after the binding update has completed, so that the confirmation dialog
    /// is not shown from inside a property setter.
    /// </summary>
    private void OnModeEdited(string previousMode, string previousArgument)
    {
        RaiseModeProperties();
        if (State != BackendState.Running)
        {
            SaveModeSettings();
            return;
        }
        Dispatcher.CurrentDispatcher.BeginInvoke(
            new Action(() => _ = ApplyRunningModeChangeAsync(previousMode, previousArgument)));
    }

    private void SaveModeSettings()
    {
        Settings.ModeArguments[Settings.Mode.Trim()] = Settings.ModeArgument;
        Settings.Save();
    }

    private async Task ApplyRunningModeChangeAsync(string previousMode, string previousArgument)
    {
        if (State != BackendState.Running)
        {
            SaveModeSettings();
            return;
        }
        if (!ConfirmCaptureAll())
        {
            Settings.Mode = previousMode;
            Settings.ModeArgument = previousArgument;
            RaiseModeProperties();
            StatusMessage = "Mode change cancelled — the proxy keeps running as before";
            return;
        }
        SaveModeSettings();
        if (MissingRequiredUrl())
            return; // upstream/reverse: applied once the URL is entered
        await RestartBackendAsync();
    }

    public bool IsModeArgumentVisible => Mode is "upstream" or "reverse" or "local" or "wireguard";

    public string ModeArgumentHint => Mode switch
    {
        "upstream" => "upstream proxy URL, e.g. http://proxy:3128 (required)",
        "reverse" => "target URL, e.g. https://api.example.com (required)",
        "local" => "process names, e.g. chrome,curl (empty = ALL)",
        "wireguard" => "key file (optional)",
        _ => "",
    };

    public bool CanChangeMode => !IsBusy;

    /// <summary>Called after the settings dialog changed values that the toolbar shows.</summary>
    public void NotifySettingsChanged()
    {
        Settings.ModeArguments[Settings.Mode.Trim()] = Settings.ModeArgument;
        RaiseModeProperties();
        OnPropertyChanged(nameof(BlockToolTip));
    }

    private void RaiseModeProperties()
    {
        OnPropertyChanged(nameof(Mode));
        OnPropertyChanged(nameof(ModeArgument));
        OnPropertyChanged(nameof(IsModeArgumentVisible));
        OnPropertyChanged(nameof(ModeArgumentHint));
    }

    /// <summary>upstream / reverse cannot start without a URL (tells the user).</summary>
    private bool MissingRequiredUrl()
    {
        var mode = Settings.Mode.Trim();
        if (mode is not ("upstream" or "reverse") || Settings.ModeArgument.Trim().Length > 0)
            return false;
        StatusMessage = $"{mode} mode needs a URL — enter it next to the mode selector and press Enter";
        return true;
    }

    /// <summary>Local mode without process names captures ALL processes: ask first. True = go ahead.</summary>
    private bool ConfirmCaptureAll()
    {
        if (Settings.Mode.Trim() != "local" || Settings.ModeArgument.Trim().Length > 0)
            return true;
        var answer = Confirm?.Invoke("Capture all processes?",
            "Local mode without process names intercepts the traffic of ALL processes on this PC.\n\n" +
            "While it runs, HTTPS fails for apps that do not trust the mitmproxy CA " +
            "(for example Node.js apps such as VS Code, Firefox, Java, Python requests).\n" +
            "Tip: enter process names next to the mode, e.g. chrome,msedge.\n\n" +
            "Administrator rights are required. Continue?") == true;
        AppendLog("Local mode for all processes " + (answer ? "confirmed" : "declined"));
        return answer;
    }


    public string StateText => State switch
    {
        BackendState.Running => "Running",
        BackendState.Offline => "Stopped",
        BackendState.Starting => "Starting…",
        BackendState.Stopping => "Stopping…",
        _ => "Backend not running",
    };

    public bool IsProxyRunning => State == BackendState.Running;
    public bool IsBackendReady => State is BackendState.Running or BackendState.Offline;

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (!SetProperty(ref _isBusy, value)) return;
            OnPropertyChanged(nameof(CanStart));
            OnPropertyChanged(nameof(CanStop));
            OnPropertyChanged(nameof(CanChangeMode));
            CommandManager.InvalidateRequerySuggested();
        }
    }

    public bool CanStart => !IsBusy && State != BackendState.Running;
    public bool CanStop => !IsBusy && State == BackendState.Running;

    public string StatusMessage
    {
        get => _statusMessage;
        set => SetProperty(ref _statusMessage, value);
    }

    public string MitmVersion
    {
        get => _mitmVersion;
        private set => SetProperty(ref _mitmVersion, value);
    }

    /// <summary>What the running proxy actually uses (settings may have changed since).</summary>
    public string ListenText => State == BackendState.Running ? _runningListen : "—";

    public string WindowTitle => State == BackendState.Running
        ? $"mitmproxy GUI — {_runningListen}"
        : "mitmproxy GUI";

    private string DisplayListenHost => string.IsNullOrWhiteSpace(Settings.ListenHost) ? "*" : Settings.ListenHost.Trim();

    /// <summary>Host a local client should use to reach the proxy.</summary>
    private string ConnectHost => Settings.ListenHost.Trim() switch
    {
        "" or "0.0.0.0" or "::" or "*" => "127.0.0.1",
        var h => h,
    };

    public int TotalCount => Flows.Count;

    public int VisibleCount
    {
        get => _visibleCount;
        private set => SetProperty(ref _visibleCount, value);
    }

    public int InterceptedCount
    {
        get => _interceptedCount;
        private set
        {
            if (SetProperty(ref _interceptedCount, value))
                CommandManager.InvalidateRequerySuggested();
        }
    }

    public FlowItem? SelectedFlow
    {
        get => _selectedFlow;
        set => SetProperty(ref _selectedFlow, value);
    }

    public string FilterText
    {
        get => _filterText;
        set
        {
            if (!SetProperty(ref _filterText, value)) return;
            _filterDebounce.Stop();
            _filterDebounce.Start();
        }
    }

    public string? FilterError
    {
        get => _filterError;
        private set => SetProperty(ref _filterError, value);
    }

    public bool InterceptEnabled
    {
        get => _interceptEnabled;
        set
        {
            if (!SetProperty(ref _interceptEnabled, value)) return;
            _ = PushInterceptAsync();
        }
    }

    public string InterceptFilter
    {
        get => _interceptFilter;
        set
        {
            if (!SetProperty(ref _interceptFilter, value)) return;
            Settings.InterceptFilter = value;
            _interceptDebounce.Stop();
            _interceptDebounce.Start();
        }
    }

    public bool InterceptRequests
    {
        get => Settings.InterceptRequests;
        set
        {
            if (Settings.InterceptRequests == value) return;
            Settings.InterceptRequests = value;
            OnPropertyChanged();
            _ = PushInterceptAsync();
        }
    }

    public bool InterceptResponses
    {
        get => Settings.InterceptResponses;
        set
        {
            if (Settings.InterceptResponses == value) return;
            Settings.InterceptResponses = value;
            OnPropertyChanged();
            _ = PushInterceptAsync();
        }
    }

    public string? InterceptFilterError
    {
        get => _interceptFilterError;
        private set => SetProperty(ref _interceptFilterError, value);
    }

    /// <summary>Block requests that match the block list.</summary>
    public bool BlockEnabled
    {
        get => Settings.BlockEnabled;
        set
        {
            if (Settings.BlockEnabled == value) return;
            _ = ApplyBlockListAsync(value, Settings.BlockRules);
        }
    }

    public string BlockToolTip =>
        $"Answer requests that match the block list with 403 ({Settings.BlockRuleCount} rules)";

    /// <summary>Errors of the last block-list update (invalid lines), or null.</summary>
    public string? BlockListError
    {
        get => _blockListError;
        private set => SetProperty(ref _blockListError, value);
    }

    public bool AutoScroll
    {
        get => Settings.AutoScroll;
        set
        {
            if (Settings.AutoScroll == value) return;
            Settings.AutoScroll = value;
            OnPropertyChanged();
        }
    }

    public bool ShowLog
    {
        get => Settings.ShowLog;
        set
        {
            if (Settings.ShowLog == value) return;
            Settings.ShowLog = value;
            OnPropertyChanged();
        }
    }

    public bool SystemProxyEnabled
    {
        get => Settings.SetSystemProxy;
        set
        {
            if (Settings.SetSystemProxy == value) return;
            Settings.SetSystemProxy = value;
            Settings.Save();
            OnPropertyChanged();
            if (State == BackendState.Running)
            {
                if (value) ApplySystemProxy();
                else RevertSystemProxy();
            }
        }
    }

    public bool SystemProxyActive
    {
        get => _systemProxyActive;
        private set => SetProperty(ref _systemProxyActive, value);
    }

    // ------------------------------------------------------------------
    // lifecycle
    // ------------------------------------------------------------------

    public async Task InitializeAsync()
    {
        if (Settings.SavedSystemProxy is not null)
        {
            RevertSystemProxy();
            AppendLog("Restored the system proxy settings left over from an abnormal exit");
        }
        TryDelete(AppPaths.SnapshotFile);
        await RunBusyAsync(async () =>
        {
            if (await LaunchAsync(proxy: false, snapshot: null))
                StatusMessage = "Ready — click Start to run the proxy";
        });
    }

    public Task StartProxyAsync() => RunBusyAsync(async () =>
    {
        if (State == BackendState.Running) return;
        if (MissingRequiredUrl())
            return;
        if (!ConfirmCaptureAll())
        {
            StatusMessage = "Start cancelled";
            return;
        }
        StatusMessage = "Starting the proxy…";
        var snapshot = await TakeSnapshotAsync();
        await StopSessionAsync();
        if (await LaunchAsync(proxy: true, snapshot))
            return;

        var details = string.Join(Environment.NewLine, _recentOutput.TakeLast(12));
        await StopSessionAsync();
        StatusMessage = "Could not start the proxy";
        ErrorOccurred?.Invoke("Could not start the proxy",
            "mitmdump output:" + Environment.NewLine + Environment.NewLine +
            (details.Length > 0 ? details : "(no output)"));
        await LaunchAsync(proxy: false, snapshot);
    });

    public Task StopProxyAsync() => RunBusyAsync(async () =>
    {
        if (State != BackendState.Running) return;
        StatusMessage = "Stopping the proxy…";
        var snapshot = await TakeSnapshotAsync();
        await StopSessionAsync();
        await LaunchAsync(proxy: false, snapshot);
        StatusMessage = "Proxy stopped";
    });

    /// <summary>Restarts the backend so that changed settings take effect.</summary>
    public Task RestartBackendAsync(bool confirmMode = false) => RunBusyAsync(async () =>
    {
        var proxy = State == BackendState.Running;
        if (proxy && confirmMode && !ConfirmCaptureAll())
        {
            StatusMessage = "Settings saved — the running proxy was not changed";
            return;
        }
        if (proxy && Settings.Mode.Trim() is "upstream" or "reverse" && Settings.ModeArgument.Trim().Length == 0)
        {
            StatusMessage = "Settings saved — enter the URL for the mode to apply them";
            return;
        }
        StatusMessage = "Restarting the backend…";
        var snapshot = await TakeSnapshotAsync();
        await StopSessionAsync();
        if (await LaunchAsync(proxy, snapshot))
        {
            StatusMessage = "Settings applied";
            return;
        }
        if (proxy)
        {
            var details = string.Join(Environment.NewLine, _recentOutput.TakeLast(12));
            await StopSessionAsync();
            ErrorOccurred?.Invoke("Could not start the proxy", "mitmdump output:" + Environment.NewLine + Environment.NewLine + details);
            await LaunchAsync(proxy: false, snapshot);
        }
    });

    public async Task ShutdownAsync()
    {
        _shuttingDown = true;
        RevertSystemProxy();
        var session = _session;
        _session = null;
        if (session is not null)
            await session.StopAsync(TimeSpan.FromSeconds(3));
        TryDelete(AppPaths.SnapshotFile);
        Settings.Save();
    }

    /// <summary>Last-resort cleanup (unhandled exception / process exit).</summary>
    public void EmergencyShutdown()
    {
        _shuttingDown = true;
        RevertSystemProxy();
        _session?.KillNow();
    }

    private async Task RunBusyAsync(Func<Task> action)
    {
        if (IsBusy) return;
        IsBusy = true;
        try
        {
            await action();
        }
        catch (Exception ex)
        {
            AppendLog("Error: " + ex.Message);
            ErrorOccurred?.Invoke("Error", ex.Message);
        }
        finally
        {
            IsBusy = false;
        }
    }

    private List<string> BuildArguments(bool proxy, string addonPath)
    {
        var s = Settings;
        var args = new List<string>();
        // user scripts run before the bridge so the GUI shows their modifications
        foreach (var script in s.ScriptList())
        {
            args.Add("-s");
            args.Add(script);
        }
        args.AddRange(["-s", addonPath, "--set", "flow_detail=0"]);
        if (proxy)
        {
            if (!string.IsNullOrWhiteSpace(s.ListenHost))
            {
                args.Add("--listen-host");
                args.Add(s.ListenHost.Trim());
            }
            args.Add("--listen-port");
            args.Add(s.ListenPort.ToString(CultureInfo.InvariantCulture));
            if (s.ModeSpec != "regular")
            {
                args.Add("--mode");
                args.Add(s.ModeSpec);
            }
        }
        else
        {
            args.Add("--no-server");
        }
        if (s.SslInsecure)
            args.Add("--ssl-insecure");
        foreach (var line in s.IgnoreHosts.Split('\n'))
        {
            var host = line.Trim();
            if (host.Length == 0) continue;
            args.Add("--ignore-hosts");
            args.Add(host);
        }
        args.AddRange(HttpFormat.SplitArgs(s.ExtraArgs));
        return args;
    }

    private async Task<bool> LaunchAsync(bool proxy, string? snapshot)
    {
        var exe = MitmLocator.FindMitmdump(Settings.MitmdumpPath);
        if (exe is null)
        {
            State = BackendState.NotAvailable;
            StatusMessage = "mitmdump.exe was not found. Set its path in Settings";
            AppendLog(StatusMessage);
            return false;
        }

        string addon;
        try
        {
            addon = MitmLocator.InstallAddon();
        }
        catch (Exception ex)
        {
            State = BackendState.NotAvailable;
            StatusMessage = "Cannot write the addon: " + ex.Message;
            AppendLog(StatusMessage);
            return false;
        }

        var args = BuildArguments(proxy, addon);
        AppendLog($"Launch: {HttpFormat.QuoteArg(exe)} {string.Join(' ', args.Select(HttpFormat.QuoteArg))}");

        var session = new BackendSession(proxy);
        session.MessageReceived += (s, m) => _inbox.Enqueue((s, m));
        session.OutputReceived += (s, line) => _inbox.Enqueue((s, new OutputLine(line)));
        session.Exited += (s, code) => _inbox.Enqueue((s, new ProcessExit(code)));
        var hello = _helloTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var exit = _exitTcs = new TaskCompletionSource<int?>(TaskCreationOptions.RunContinuationsAsynchronously);
        _recentOutput.Clear();
        _wireGuardCapture = null;
        _wireGuardConfFromLog = null;
        _session = session;
        _backendHasViewFilter = false;
        State = BackendState.Starting;

        try
        {
            session.Start(new BackendLaunchOptions(exe, args, Settings.BodyLimitKb * 1024L, Settings.MaxFlows,
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                new Dictionary<string, string> { ["MITMGUI_BLOCKLIST_FILE"] = WriteBlockListFile() }));
        }
        catch (Exception ex)
        {
            _session = null;
            State = BackendState.NotAvailable;
            StatusMessage = "Cannot start mitmdump: " + ex.Message;
            AppendLog(StatusMessage);
            return false;
        }

        bool connected;
        try
        {
            connected = await hello.Task.WaitAsync(TimeSpan.FromSeconds(90));
        }
        catch (TimeoutException)
        {
            AppendLog("Timed out waiting for mitmdump to connect");
            connected = false;
        }
        if (!connected || _session != session)
        {
            await AbandonAsync(session);
            return false;
        }

        try
        {
            await PushInterceptAsync();
            await PushBlockListAsync(); // already active from the file; this reports invalid lines
            if (snapshot is not null && File.Exists(snapshot) && _byId.Count > 0)
            {
                var data = await session.RequestAsync("load", new()
                {
                    ["path"] = snapshot,
                    ["emit"] = false,
                    ["keep_ids"] = _byId.Keys.ToList(),
                }, TimeSpan.FromMinutes(5));
                AppendLog($"Carried over {GetInt(data, "count")} flows to the new backend");
            }
            await ApplyFilterAsync();
        }
        catch (BackendCommandException ex)
        {
            AppendLog("Backend initialization failed: " + ex.Message);
        }

        if (proxy)
        {
            if (!await WaitUntilListeningAsync(exit.Task) || _session != session)
            {
                await AbandonAsync(session);
                return false;
            }
            _runningMode = Settings.Mode.Trim();
            _runningListen = $"{DisplayListenHost}:{Settings.ListenPort}  [{Settings.ModeSpec}]";
            State = BackendState.Running;
            if (Settings.SetSystemProxy)
                ApplySystemProxy();
            StatusMessage = IsWireGuardActive
                ? "WireGuard server started — click \"WireGuard Config\" in the toolbar to get the client configuration"
                : $"Proxy started ({DisplayListenHost}:{Settings.ListenPort})";
        }
        else
        {
            if (exit.Task.IsCompleted || _session != session)
            {
                await AbandonAsync(session);
                return false;
            }
            State = BackendState.Offline;
        }
        return true;
    }

    private async Task AbandonAsync(BackendSession session)
    {
        if (_session == session)
            _session = null;
        State = BackendState.NotAvailable;
        await session.StopAsync(TimeSpan.FromSeconds(2));
    }

    /// <summary>
    /// mitmdump terminates shortly after start when it cannot bind (e.g. port in use),
    /// so wait until the listen port accepts connections or the process exits.
    /// </summary>
    private async Task<bool> WaitUntilListeningAsync(Task exitTask)
    {
        var tcpMode = Settings.Mode.Trim() is "regular" or "upstream" or "socks5" or "reverse" or "transparent";
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(tcpMode ? 5 : 1.5);
        while (DateTime.UtcNow < deadline)
        {
            if (exitTask.IsCompleted) return false;
            if (tcpMode && await CanConnectAsync(ConnectHost, Settings.ListenPort))
            {
                // the startup error check may still terminate the process
                return await Task.WhenAny(exitTask, Task.Delay(300)) != exitTask;
            }
            if (await Task.WhenAny(exitTask, Task.Delay(150)) == exitTask) return false;
        }
        return !exitTask.IsCompleted;
    }

    private static async Task<bool> CanConnectAsync(string host, int port)
    {
        try
        {
            using var client = new TcpClient();
            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
            await client.ConnectAsync(host, port, cts.Token);
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private async Task StopSessionAsync()
    {
        var session = _session;
        if (session is null) return;
        _session = null; // ignore everything it still sends
        State = BackendState.Stopping;
        RevertSystemProxy();
        await session.StopAsync(TimeSpan.FromSeconds(5));
        State = BackendState.NotAvailable;
    }

    /// <summary>Saves the backend's flows so that a new backend process can take them over.</summary>
    private async Task<string?> TakeSnapshotAsync()
    {
        var session = _session;
        if (session is not { IsConnected: true } || _byId.Count == 0)
        {
            TryDelete(AppPaths.SnapshotFile);
            return null;
        }
        try
        {
            Directory.CreateDirectory(AppPaths.DataDir);
            await session.RequestAsync("save", new() { ["path"] = AppPaths.SnapshotFile, ["ids"] = null },
                TimeSpan.FromMinutes(2));
            return AppPaths.SnapshotFile;
        }
        catch (BackendCommandException ex)
        {
            AppendLog("Failed to save flows for the new backend: " + ex.Message);
            return null;
        }
    }

    private void HandleExit(BackendSession session, int? code)
    {
        if (session != _session) return; // stopped on purpose
        AppendLog($"mitmdump exited (exit code {code?.ToString(CultureInfo.InvariantCulture) ?? "?"})");
        _exitTcs?.TrySetResult(code);
        _helloTcs?.TrySetResult(false);
        if (State == BackendState.Starting) return; // LaunchAsync deals with it

        _session = null;
        RevertSystemProxy();
        var wasProxy = State == BackendState.Running;
        State = BackendState.NotAvailable;
        StatusMessage = "mitmdump exited unexpectedly";
        if (_shuttingDown) return;
        if (wasProxy)
        {
            ErrorOccurred?.Invoke("mitmdump exited",
                "The proxy exited unexpectedly.\n\n" + string.Join(Environment.NewLine, _recentOutput.TakeLast(12)));
        }
        _ = RunBusyAsync(() => LaunchAsync(proxy: false, snapshot: null));
    }

    // ------------------------------------------------------------------
    // message pump (UI thread)
    // ------------------------------------------------------------------

    private void Pump()
    {
        if (_inbox.IsEmpty && _pendingLog.Count == 0) return;
        var sw = Stopwatch.StartNew();
        var flowsChanged = false;
        FlowItem? newest = null;

        while (sw.ElapsedMilliseconds < 60 && _inbox.TryDequeue(out var entry))
        {
            var (session, item) = entry;
            switch (item)
            {
                case OutputLine line:
                    var text = AnsiEscape().Replace(line.Text, "");
                    _pendingLog.Add(text);
                    _recentOutput.AddLast(text);
                    if (_recentOutput.Count > RecentOutputLines) _recentOutput.RemoveFirst();
                    if (session == _session) CaptureWireGuardConf(text);
                    break;

                case ProcessExit exit:
                    HandleExit(session, exit.Code);
                    break;

                case BridgeMessage { Type: "reply" } reply:
                    session.TryCompleteReply(reply);
                    break;

                case BridgeMessage msg when session == _session:
                    switch (msg.Type)
                    {
                        case "hello":
                            MitmVersion = msg.Version ?? "";
                            _helloTcs?.TrySetResult(true);
                            break;
                        case "flow" when msg.Flow is not null:
                            newest = UpsertFlow(msg.Flow) ?? newest;
                            flowsChanged = true;
                            break;
                        case "ws" when msg.Id is not null && msg.Message is not null:
                            if (_byId.TryGetValue(msg.Id, out var flow))
                                flow.AddWebSocketMessage(msg.Message);
                            break;
                    }
                    break;
            }
        }

        if (flowsChanged)
        {
            EnforceMaxFlows();
            UpdateCounts();
            if (newest is not null && AutoScroll && FlowsView.Contains(newest))
                NewestFlowAdded?.Invoke(newest);
        }
        FlushLog();
    }

    private FlowItem? UpsertFlow(FlowDto dto)
    {
        if (_byId.TryGetValue(dto.Id, out var existing))
        {
            existing.Apply(dto);
            return null;
        }
        var item = new FlowItem(dto.Id, _nextIndex++);
        item.Apply(dto);
        _byId[dto.Id] = item;
        Flows.Add(item);
        return item;
    }

    private void EnforceMaxFlows()
    {
        var excess = Flows.Count - Settings.MaxFlows;
        if (excess <= 0) return;
        foreach (var victim in Flows.Where(f => !f.Intercepted).Take(excess).ToList())
        {
            Flows.Remove(victim);
            _byId.Remove(victim.Id);
        }
    }

    private void UpdateCounts()
    {
        OnPropertyChanged(nameof(TotalCount));
        VisibleCount = FlowsView.Count;
        InterceptedCount = Flows.Count(f => f.Intercepted);
    }

    public void AppendLog(string message)
    {
        _pendingLog.Add($"[{DateTime.Now:HH:mm:ss.fff}] [gui] {message}");
    }

    private void FlushLog()
    {
        if (_pendingLog.Count == 0) return;
        var lines = _pendingLog.ToArray();
        _pendingLog.Clear();
        LogLines?.Invoke(lines);
    }

    [GeneratedRegex(@"\x1B\[[0-9;?]*[ -/]*[@-~]")]
    private static partial Regex AnsiEscape();

    // ------------------------------------------------------------------
    // filtering
    // ------------------------------------------------------------------

    private bool FilterPredicate(object obj) =>
        obj is FlowItem f && _filterMode switch
        {
            FilterMode.Text => f.SearchText.Contains(_filterNeedle, StringComparison.OrdinalIgnoreCase),
            FilterMode.Expression => f.ViewMatch,
            _ => true,
        };

    /// <summary>mitmproxy filter expressions (~...) and Python expressions (py: ...) are evaluated by the backend.</summary>
    public static bool IsBackendFilter(string text) =>
        text.Contains('~') ||
        text.StartsWith("py:", StringComparison.OrdinalIgnoreCase) ||
        text.StartsWith("python:", StringComparison.OrdinalIgnoreCase);

    public void ApplyFilterNow()
    {
        _filterDebounce.Stop();
        _ = ApplyFilterAsync();
    }

    private async Task ApplyFilterAsync()
    {
        var version = ++_filterVersion;
        var text = FilterText.Trim();
        var session = _session;

        if (text.Length == 0)
        {
            _filterMode = FilterMode.None;
            FilterError = null;
        }
        else if (!IsBackendFilter(text))
        {
            _filterMode = FilterMode.Text;
            _filterNeedle = text;
            FilterError = null;
        }
        else if (session is not { IsConnected: true })
        {
            _filterMode = FilterMode.Invalid;
            FilterError = "The backend must be running to evaluate filter expressions";
        }
        else
        {
            try
            {
                var data = await session.RequestAsync("set_view_filter", new() { ["filter"] = text });
                if (version != _filterVersion) return;
                _backendHasViewFilter = true;
                var ids = new HashSet<string>();
                if (data.ValueKind == JsonValueKind.Object && data.TryGetProperty("ids", out var arr) &&
                    arr.ValueKind == JsonValueKind.Array)
                {
                    foreach (var id in arr.EnumerateArray())
                        ids.Add(id.GetString() ?? "");
                }
                foreach (var f in Flows)
                    f.ViewMatch = ids.Contains(f.Id);
                _filterMode = FilterMode.Expression;
                FilterError = null;
            }
            catch (BackendCommandException ex)
            {
                if (version != _filterVersion) return;
                _filterMode = FilterMode.Invalid;
                FilterError = ex.Message;
            }
        }

        if (_filterMode != FilterMode.Expression && _backendHasViewFilter && session is { IsConnected: true })
        {
            _backendHasViewFilter = false;
            try
            {
                await session.RequestAsync("set_view_filter", new() { ["filter"] = "" });
            }
            catch (BackendCommandException)
            {
                // not important
            }
            if (version != _filterVersion) return;
        }

        FlowsView.Refresh();
        UpdateCounts();
    }

    // ------------------------------------------------------------------
    // intercept
    // ------------------------------------------------------------------

    private async Task PushInterceptAsync()
    {
        _interceptDebounce.Stop();
        var session = _session;
        if (session is not { IsConnected: true }) return;
        try
        {
            await session.RequestAsync("set_intercept", new()
            {
                ["enabled"] = InterceptEnabled,
                ["filter"] = InterceptFilter,
                ["requests"] = InterceptRequests,
                ["responses"] = InterceptResponses,
            });
            InterceptFilterError = null;
        }
        catch (BackendCommandException ex)
        {
            InterceptFilterError = ex.Message;
        }
    }

    // ------------------------------------------------------------------
    // block list
    // ------------------------------------------------------------------

    private string WriteBlockListFile()
    {
        var path = AppPaths.BlockListFile;
        try
        {
            Directory.CreateDirectory(AppPaths.DataDir);
            File.WriteAllText(path, JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["enabled"] = Settings.BlockEnabled,
                ["rules"] = Settings.BlockRuleLines(),
            }));
        }
        catch (Exception ex)
        {
            AppendLog("Cannot write the block list file: " + ex.Message);
        }
        return path;
    }

    /// <summary>Saves and applies the block list. Returns the invalid lines (empty = all valid).</summary>
    public async Task<IReadOnlyList<string>> ApplyBlockListAsync(bool enabled, string rules)
    {
        Settings.BlockEnabled = enabled;
        Settings.BlockRules = rules;
        Settings.Save();
        WriteBlockListFile();
        OnPropertyChanged(nameof(BlockEnabled));
        OnPropertyChanged(nameof(BlockToolTip));
        return await PushBlockListAsync();
    }

    /// <summary>Adds one rule (from the flow list) and makes sure blocking is enabled.</summary>
    public async Task AddBlockRuleAsync(string rule)
    {
        var lines = Settings.BlockRuleLines();
        if (lines.Any(l => string.Equals(l, rule, StringComparison.OrdinalIgnoreCase)))
        {
            StatusMessage = "Already in the block list: " + rule;
            if (!Settings.BlockEnabled)
                await ApplyBlockListAsync(true, Settings.BlockRules);
            return;
        }
        var text = Settings.BlockRules.TrimEnd();
        text = text.Length == 0 ? rule : text + Environment.NewLine + rule;
        var errors = await ApplyBlockListAsync(true, text);
        StatusMessage = errors.Count == 0 ? "Blocked: " + rule : "Block list: " + string.Join("; ", errors);
    }

    private async Task<IReadOnlyList<string>> PushBlockListAsync()
    {
        var session = _session;
        if (session is not { IsConnected: true }) return [];
        try
        {
            var data = await session.RequestAsync("set_blocklist", new()
            {
                ["enabled"] = Settings.BlockEnabled,
                ["rules"] = Settings.BlockRuleLines(),
            });
            var errors = new List<string>();
            if (data.ValueKind == JsonValueKind.Object && data.TryGetProperty("errors", out var arr) &&
                arr.ValueKind == JsonValueKind.Array)
            {
                errors.AddRange(arr.EnumerateArray().Select(e => e.GetString() ?? ""));
            }
            BlockListError = errors.Count > 0 ? string.Join("; ", errors) : null;
            if (errors.Count > 0)
                AppendLog("Invalid block list rules: " + BlockListError);
            return errors;
        }
        catch (BackendCommandException ex)
        {
            BlockListError = ex.Message;
            return [ex.Message];
        }
    }

    // ------------------------------------------------------------------
    // flow actions
    // ------------------------------------------------------------------

    private BackendSession RequireBackend() =>
        _session is { IsConnected: true } s ? s : throw new BackendCommandException("The backend is not running");

    /// <summary>Runs an action and reports failures in the status bar.</summary>
    public async Task RunActionAsync(Func<Task> action)
    {
        try
        {
            await action();
        }
        catch (BackendCommandException ex)
        {
            StatusMessage = "Failed: " + ex.Message;
            AppendLog("Operation failed: " + ex.Message);
        }
    }

    public async Task ResumeAsync(FlowItem flow, RequestEdit? request = null, ResponseEdit? response = null)
    {
        await RequireBackend().RequestAsync("resume", new()
        {
            ["id"] = flow.Id,
            ["request"] = request is { IsEmpty: false } ? request : null,
            ["response"] = response is { IsEmpty: false } ? response : null,
        });
    }

    public async Task ResumeAllAsync()
    {
        var data = await RequireBackend().RequestAsync("resume_all");
        StatusMessage = $"Resumed {GetInt(data, "resumed")} flows";
    }

    public async Task KillAsync(IEnumerable<FlowItem> flows)
    {
        var backend = RequireBackend();
        var count = 0;
        foreach (var flow in flows.Where(f => f.Live && f.Error is null))
        {
            await backend.RequestAsync("kill", new() { ["id"] = flow.Id });
            count++;
        }
        StatusMessage = count > 0 ? $"Killed {count} flows" : "No running flows to kill";
    }

    public async Task ReplayAsync(IEnumerable<FlowItem> flows, RequestEdit? edit = null)
    {
        var backend = RequireBackend();
        var count = 0;
        foreach (var flow in flows)
        {
            await backend.RequestAsync("replay", new()
            {
                ["id"] = flow.Id,
                ["request"] = edit is { IsEmpty: false } ? edit : null,
            });
            count++;
        }
        StatusMessage = $"Replayed {count} flows";
    }

    public async Task DeleteAsync(IReadOnlyList<FlowItem> flows)
    {
        if (flows.Count == 0) return;
        var ids = flows.Select(f => f.Id).ToList();
        if (flows.Count > Flows.Count / 2)
        {
            var remove = ids.ToHashSet();
            var keep = Flows.Where(f => !remove.Contains(f.Id)).ToList();
            Flows.Clear();
            foreach (var f in keep) Flows.Add(f);
        }
        else
        {
            foreach (var f in flows) Flows.Remove(f);
        }
        foreach (var id in ids) _byId.Remove(id);
        UpdateCounts();
        if (_session is { IsConnected: true } s)
            await s.RequestAsync("drop", new() { ["ids"] = ids });
    }

    public async Task ClearAsync()
    {
        SelectedFlow = null;
        Flows.Clear();
        _byId.Clear();
        _nextIndex = 1;
        UpdateCounts();
        TryDelete(AppPaths.SnapshotFile);
        if (_session is { IsConnected: true } s)
            await s.RequestAsync("clear");
        StatusMessage = "All flows deleted";
    }

    public async Task<int> SaveFlowsAsync(string path, IReadOnlyList<FlowItem>? flows)
    {
        var ids = (flows ?? Flows).Select(f => f.Id).ToList();
        var data = await RequireBackend().RequestAsync("save", new() { ["path"] = path, ["ids"] = ids },
            TimeSpan.FromMinutes(5));
        var count = GetInt(data, "count");
        StatusMessage = $"Saved {count} flows: {path}";
        return count;
    }

    public async Task<int> OpenFlowsAsync(string path)
    {
        var data = await RequireBackend().RequestAsync("load", new() { ["path"] = path, ["emit"] = true },
            TimeSpan.FromMinutes(10));
        var count = GetInt(data, "count");
        var skipped = GetInt(data, "skipped");
        StatusMessage = $"Loaded {count} flows" + (skipped > 0 ? $" (skipped {skipped} non-HTTP flows)" : "");
        return count;
    }

    public int ExportHar(string path, IEnumerable<FlowItem> flows)
    {
        var count = HarExporter.Export(path, flows);
        StatusMessage = $"Exported {count} flows to HAR: {path}";
        return count;
    }

    public IReadOnlyList<FlowItem> VisibleFlows() => FlowsView.Cast<FlowItem>().ToList();

    // ------------------------------------------------------------------
    // WireGuard
    // ------------------------------------------------------------------

    /// <summary>
    /// Fallback: mitmproxy prints the client configuration ([Interface] ... [Peer] ...)
    /// when the WireGuard server starts; keep the last one.
    /// </summary>
    private void CaptureWireGuardConf(string line)
    {
        var text = line.Trim();
        if (text == "[Interface]")
        {
            _wireGuardCapture = [text];
            return;
        }
        if (_wireGuardCapture is null) return;
        if (text.Contains("-----", StringComparison.Ordinal) || _wireGuardCapture.Count > 24)
        {
            if (_wireGuardCapture.Any(l => l.StartsWith("Endpoint", StringComparison.OrdinalIgnoreCase)))
                _wireGuardConfFromLog = string.Join("\n", _wireGuardCapture).Trim() + "\n";
            _wireGuardCapture = null;
            return;
        }
        _wireGuardCapture.Add(text);
    }

    /// <summary>Client configurations of the running WireGuard server(s).</summary>
    public async Task<IReadOnlyList<WireGuardClientConfig>> GetWireGuardConfigsAsync()
    {
        var result = new List<WireGuardClientConfig>();
        if (_session is { IsConnected: true } session)
        {
            try
            {
                var data = await session.RequestAsync("wireguard_conf");
                if (data.ValueKind == JsonValueKind.Object && data.TryGetProperty("configs", out var configs) &&
                    configs.ValueKind == JsonValueKind.Array)
                {
                    foreach (var c in configs.EnumerateArray())
                    {
                        var conf = c.TryGetProperty("conf", out var t) ? t.GetString() : null;
                        var mode = c.TryGetProperty("mode", out var m) ? m.GetString() : null;
                        if (!string.IsNullOrWhiteSpace(conf))
                            result.Add(new WireGuardClientConfig(mode ?? "wireguard", conf));
                    }
                }
            }
            catch (BackendCommandException ex)
            {
                AppendLog("Cannot get the WireGuard configuration: " + ex.Message);
            }
        }
        if (result.Count == 0 && _wireGuardConfFromLog is { } fromLog)
            result.Add(new WireGuardClientConfig("wireguard", fromLog));
        return result;
    }

    // ------------------------------------------------------------------
    // system proxy
    // ------------------------------------------------------------------

    private void ApplySystemProxy()
    {
        if (!Settings.IsExplicitProxyMode)
        {
            AppendLog($"The system proxy is not used in '{Settings.Mode}' mode");
            return;
        }
        try
        {
            if (Settings.SavedSystemProxy is null)
            {
                Settings.SavedSystemProxy = SystemProxy.Capture();
                Settings.Save();
            }
            var hostPort = $"{ConnectHost}:{Settings.ListenPort}";
            var server = Settings.Mode.Trim() == "socks5" ? $"socks={hostPort}" : hostPort;
            SystemProxy.Enable(server, Settings.ProxyBypass);
            SystemProxyActive = true;
            AppendLog($"System proxy set to {server}");
        }
        catch (Exception ex)
        {
            AppendLog("Cannot set the system proxy: " + ex.Message);
        }
    }

    private void RevertSystemProxy()
    {
        if (Settings.SavedSystemProxy is not { } snapshot)
        {
            SystemProxyActive = false;
            return;
        }
        try
        {
            SystemProxy.Restore(snapshot);
        }
        catch (Exception ex)
        {
            AppendLog("Cannot restore the system proxy: " + ex.Message);
            return;
        }
        Settings.SavedSystemProxy = null;
        Settings.Save();
        SystemProxyActive = false;
        AppendLog("System proxy settings restored");
    }

    // ------------------------------------------------------------------
    // helpers
    // ------------------------------------------------------------------

    private static int GetInt(JsonElement data, string name) =>
        data.ValueKind == JsonValueKind.Object && data.TryGetProperty(name, out var v) && v.TryGetInt32(out var i)
            ? i
            : 0;

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch (Exception)
        {
            // ignore
        }
    }
}
