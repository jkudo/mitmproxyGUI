namespace MitmproxyGui.OpenVpn;

public enum VpnState { Stopped, Connecting, Connected, Reconnecting, Failed }

/// <summary>
/// Keeps an OpenVPN session up and exposes it as a local HTTP proxy whose port stays the same across
/// reconnects. While the tunnel is down the proxy answers 502: nothing is ever sent directly.
/// </summary>
public sealed class VpnTunnel : IAsyncDisposable
{
    private static readonly int[] RetryDelaysSeconds = [2, 5, 10, 30, 60];

    private readonly Func<OvpnConfig> _loadConfig;
    private readonly string? _username;
    private readonly string? _password;
    private readonly Action<string> _log;
    private readonly VpnHttpProxy _proxy;
    private readonly CancellationTokenSource _stop = new();
    private readonly object _stateLock = new();
    private volatile VpnNetwork? _network;
    private volatile TaskCompletionSource<VpnNetwork> _ready = NewReady();
    private OpenVpnClient? _client;
    private TaskCompletionSource? _lost;
    private Task? _runner;
    private int _attempt = -1;

    /// <summary>How long a request waits for a tunnel that is still (re)connecting.</summary>
    private static readonly TimeSpan ConnectWait = TimeSpan.FromSeconds(15);

    /// <param name="loadConfig">Reads and parses the configuration; called before every connection attempt.</param>
    public VpnTunnel(Func<OvpnConfig> loadConfig, string? username, string? password, Action<string>? log = null)
    {
        _loadConfig = loadConfig;
        _username = username;
        _password = password;
        _log = log ?? (_ => { });
        _proxy = new VpnHttpProxy(GetNetworkAsync, _log);
    }

    private static TaskCompletionSource<VpnNetwork> NewReady() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>The tunnel's network; waits while it is connecting. Null when it is not available.</summary>
    private async Task<VpnNetwork?> GetNetworkAsync(CancellationToken token)
    {
        if (_network is { } network) return network;
        if (State == VpnState.Failed || _stop.IsCancellationRequested) return null;
        try
        {
            return await _ready.Task.WaitAsync(ConnectWait, token);
        }
        catch (Exception ex) when (ex is TimeoutException or OperationCanceledException)
        {
            return null;
        }
    }

    public VpnTunnel(OvpnConfig config, string? username, string? password, Action<string>? log = null)
        : this(() => config, username, password, log)
    {
    }

    public int ProxyPort => _proxy.Port;
    public VpnState State { get; private set; } = VpnState.Stopped;

    /// <summary>"10.64.0.130, server 185.208.11.203:1195" while connected, otherwise the reason it is not.</summary>
    public string? Detail { get; private set; }

    public int ActiveConnections => _proxy.ActiveConnections;

    /// <summary>Raised on a background thread.</summary>
    public event Action? StateChanged;

    /// <summary>Connects in the background and keeps reconnecting (except after authentication or configuration errors).</summary>
    public void Start()
    {
        _runner ??= Task.Run(() => RunAsync(connected: false));
    }

    /// <summary>Connects once (throws if that fails), then keeps the tunnel up in the background.</summary>
    public async Task StartAsync(CancellationToken token = default)
    {
        SetState(VpnState.Connecting, null);
        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, _stop.Token);
            await ConnectOnceAsync(_loadConfig(), linked.Token);
        }
        catch (Exception ex)
        {
            SetState(VpnState.Failed, ex.Message);
            throw;
        }
        _runner = Task.Run(() => RunAsync(connected: true));
    }

    public async ValueTask DisposeAsync()
    {
        _stop.Cancel();
        if (_runner is not null)
        {
            try { await _runner.WaitAsync(TimeSpan.FromSeconds(5)); } catch (Exception) { }
        }
        await TearDownAsync();
        await _proxy.DisposeAsync();
        SetState(VpnState.Stopped, null);
    }

    private async Task RunAsync(bool connected)
    {
        int failures = 0;
        string? lastError = null;
        bool everConnected = connected;
        while (!_stop.IsCancellationRequested)
        {
            if (connected)
            {
                try
                {
                    await _lost!.Task.WaitAsync(_stop.Token);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                await TearDownAsync();
                connected = false;
                failures = 1;
                lastError = "connection lost";
                continue;
            }

            if (failures > 0)
            {
                int delay = RetryDelaysSeconds[Math.Min(failures - 1, RetryDelaysSeconds.Length - 1)];
                SetState(everConnected ? VpnState.Reconnecting : VpnState.Connecting, $"{lastError}; retrying in {delay} s");
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(delay), _stop.Token);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
            }
            else
            {
                SetState(VpnState.Connecting, null);
            }

            OvpnConfig config;
            try
            {
                config = _loadConfig();
                var problems = config.Validate().ToList();
                if (problems.Count > 0) throw new OpenVpnException("unsupported configuration: " + string.Join("; ", problems));
            }
            catch (Exception ex)
            {
                SetState(VpnState.Failed, ex.Message); // retrying cannot fix the file
                return;
            }

            try
            {
                await ConnectOnceAsync(config, _stop.Token);
                connected = everConnected = true;
                failures = 0;
            }
            catch (OperationCanceledException) when (_stop.IsCancellationRequested)
            {
                return;
            }
            catch (OpenVpnAuthenticationException ex)
            {
                SetState(VpnState.Failed, ex.Message); // retrying would only risk a lockout
                return;
            }
            catch (Exception ex)
            {
                failures++;
                lastError = ex.Message;
                _log("OpenVPN: connection attempt failed: " + ex.Message);
            }
        }
    }

    private async Task ConnectOnceAsync(OvpnConfig config, CancellationToken token)
    {
        // remote-random starts at a random server; every further attempt takes the next one
        if (_attempt < 0) _attempt = config.RemoteRandom ? Random.Shared.Next(0, 1 << 16) : 0;
        var client = new OpenVpnClient(config, _username, _password, message => _log("OpenVPN: " + message), _attempt++);
        var lost = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        client.Faulted += _ => lost.TrySetResult();
        try
        {
            var push = await client.ConnectAsync(token);
            _client = client;
            _lost = lost;
            var network = new VpnNetwork(client);
            _network = network;
            _ready.TrySetResult(network);
            SetState(VpnState.Connected, $"{push.LocalAddress}, server {client.ServerEndPoint}");
        }
        catch
        {
            await client.DisposeAsync();
            throw;
        }
    }

    private async Task TearDownAsync()
    {
        var network = _network;
        _network = null;
        if (_ready.Task.IsCompleted) _ready = NewReady();
        network?.Dispose();
        var client = _client;
        _client = null;
        if (client is not null) await client.DisposeAsync();
    }

    private void SetState(VpnState state, string? detail)
    {
        lock (_stateLock)
        {
            if (_stop.IsCancellationRequested && state != VpnState.Stopped) return; // disposed: only report the stop
            State = state;
            Detail = detail;
        }
        if (state is VpnState.Failed or VpnState.Stopped) _ready.TrySetCanceled(); // waiting requests get 502 now
        StateChanged?.Invoke();
    }
}
