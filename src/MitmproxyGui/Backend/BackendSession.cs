using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace MitmproxyGui.Backend;

public sealed record BackendLaunchOptions(
    string MitmdumpPath,
    IReadOnlyList<string> Arguments,
    long BodyLimit,
    int MaxFlows,
    string WorkingDirectory,
    IReadOnlyDictionary<string, string>? Environment = null);

/// <summary>
/// One running mitmdump process plus the TCP bridge to the addon inside it.
/// Events are raised on background threads.
/// </summary>
public sealed class BackendSession
{
    private static readonly UTF8Encoding Utf8NoBom = new(false);

    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly string _token = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
    private readonly CancellationTokenSource _cts = new();
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly ConcurrentDictionary<int, TaskCompletionSource<BridgeMessage>> _pending = new();
    private Process? _process;
    private JobObject? _job;
    private TcpClient? _client;
    private volatile NetworkStream? _stream;
    private int _nextRid;
    private int _exitRaised;

    public BackendSession(bool isProxy)
    {
        IsProxy = isProxy;
    }

    /// <summary>Raised for every message from the addon (including the hello).</summary>
    public event Action<BackendSession, BridgeMessage>? MessageReceived;

    /// <summary>Raised for every stdout/stderr line of mitmdump.</summary>
    public event Action<BackendSession, string>? OutputReceived;

    /// <summary>Raised once when the mitmdump process has exited.</summary>
    public event Action<BackendSession, int?>? Exited;

    /// <summary>True when mitmdump runs a proxy server, false for the offline (no-server) backend.</summary>
    public bool IsProxy { get; }

    public bool IsConnected => _stream is not null;

    public bool StopRequested { get; private set; }

    public void Start(BackendLaunchOptions options)
    {
        _listener.Start(1);
        var port = ((IPEndPoint)_listener.LocalEndpoint).Port;

        var psi = new ProcessStartInfo(options.MitmdumpPath)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Utf8NoBom,
            StandardErrorEncoding = Utf8NoBom,
            WorkingDirectory = options.WorkingDirectory,
        };
        foreach (var arg in options.Arguments)
            psi.ArgumentList.Add(arg);
        psi.Environment["MITMGUI_PORT"] = port.ToString(CultureInfo.InvariantCulture);
        psi.Environment["MITMGUI_TOKEN"] = _token;
        psi.Environment["MITMGUI_BODY_LIMIT"] = options.BodyLimit.ToString(CultureInfo.InvariantCulture);
        psi.Environment["MITMGUI_MAX_FLOWS"] = options.MaxFlows.ToString(CultureInfo.InvariantCulture);
        psi.Environment["PYTHONIOENCODING"] = "utf-8";
        psi.Environment["PYTHONUTF8"] = "1";
        psi.Environment["PYTHONUNBUFFERED"] = "1";
        psi.Environment["NO_COLOR"] = "1";
        foreach (var (key, value) in options.Environment ?? new Dictionary<string, string>())
            psi.Environment[key] = value;

        var process = new Process { StartInfo = psi, EnableRaisingEvents = true };
        process.OutputDataReceived += (_, e) => { if (e.Data is not null) OutputReceived?.Invoke(this, e.Data); };
        process.ErrorDataReceived += (_, e) => { if (e.Data is not null) OutputReceived?.Invoke(this, e.Data); };
        process.Exited += OnProcessExited;
        try
        {
            process.Start();
        }
        catch
        {
            _listener.Stop();
            throw;
        }
        _process = process;

        try
        {
            _job = new JobObject();
            _job.TryAssign(process);
        }
        catch (Exception)
        {
            _job = null; // not fatal: we still stop the process explicitly
        }

        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        _ = Task.Run(RunBridgeAsync);
    }

    private void OnProcessExited(object? sender, EventArgs e)
    {
        Task.Run(() =>
        {
            int? code = null;
            try
            {
                _process?.WaitForExit(5000); // flush remaining output
                code = _process?.ExitCode;
            }
            catch (Exception)
            {
                // ignore
            }
            _cts.Cancel();
            if (Interlocked.Exchange(ref _exitRaised, 1) == 0)
                Exited?.Invoke(this, code);
        });
    }

    private async Task RunBridgeAsync()
    {
        try
        {
            StreamReader reader;
            BridgeMessage hello;
            using (var acceptCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token))
            {
                acceptCts.CancelAfter(TimeSpan.FromSeconds(120));
                while (true)
                {
                    var client = await _listener.AcceptTcpClientAsync(acceptCts.Token);
                    client.NoDelay = true;
                    var stream = client.GetStream();
                    var r = new StreamReader(stream, Utf8NoBom, false, 1 << 16);
                    string? line;
                    try
                    {
                        line = await r.ReadLineAsync(acceptCts.Token);
                    }
                    catch (IOException)
                    {
                        line = null;
                    }
                    var msg = line is null ? null : Parse(line);
                    if (msg is { Type: "hello", Token: not null } && TokenMatches(msg.Token))
                    {
                        _client = client;
                        _stream = stream;
                        reader = r;
                        hello = msg;
                        break;
                    }
                    client.Dispose();
                }
            }
            _listener.Stop();
            MessageReceived?.Invoke(this, hello);

            while (true)
            {
                var line = await reader.ReadLineAsync(_cts.Token);
                if (line is null)
                    break;
                var msg = Parse(line);
                if (msg is not null)
                    MessageReceived?.Invoke(this, msg);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
        {
        }
        catch (Exception ex)
        {
            OutputReceived?.Invoke(this, $"[gui] bridge error: {ex.Message}");
        }
        finally
        {
            try { _listener.Stop(); } catch (Exception) { /* ignore */ }
            _stream = null;
            foreach (var key in _pending.Keys)
            {
                if (_pending.TryRemove(key, out var tcs))
                    tcs.TrySetException(new BackendCommandException("Lost the connection to the backend"));
            }
        }
    }

    private BridgeMessage? Parse(string line)
    {
        try
        {
            return JsonSerializer.Deserialize<BridgeMessage>(line, BridgeJson.Options);
        }
        catch (JsonException ex)
        {
            OutputReceived?.Invoke(this, $"[gui] ignored an invalid message: {ex.Message}");
            return null;
        }
    }

    private bool TokenMatches(string token) =>
        CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(token), Encoding.ASCII.GetBytes(_token));

    public async Task SendAsync(Dictionary<string, object?> command)
    {
        var stream = _stream ?? throw new BackendCommandException("Not connected to the backend");
        var json = JsonSerializer.SerializeToUtf8Bytes(command, BridgeJson.Options);
        var buffer = new byte[json.Length + 1];
        json.CopyTo(buffer, 0);
        buffer[^1] = (byte)'\n';
        await _writeLock.WaitAsync();
        try
        {
            await stream.WriteAsync(buffer);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or SocketException)
        {
            throw new BackendCommandException("Failed to send to the backend: " + ex.Message);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    /// <summary>
    /// Sends a command and waits for its reply. The reply is completed by
    /// <see cref="TryCompleteReply"/>, which the UI calls in message order.
    /// </summary>
    public async Task<JsonElement> RequestAsync(string command, Dictionary<string, object?>? args = null,
        TimeSpan? timeout = null)
    {
        var rid = Interlocked.Increment(ref _nextRid);
        var payload = args is null ? new Dictionary<string, object?>() : new Dictionary<string, object?>(args);
        payload["cmd"] = command;
        payload["rid"] = rid;
        var tcs = new TaskCompletionSource<BridgeMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[rid] = tcs;
        try
        {
            await SendAsync(payload);
            var reply = await tcs.Task.WaitAsync(timeout ?? TimeSpan.FromSeconds(30));
            if (!reply.Ok)
                throw new BackendCommandException(reply.Error ?? "unknown error");
            return reply.Data;
        }
        catch (TimeoutException)
        {
            throw new BackendCommandException($"The backend did not respond ({command})");
        }
        finally
        {
            _pending.TryRemove(rid, out _);
        }
    }

    public bool TryCompleteReply(BridgeMessage reply)
    {
        if (reply.Rid is int rid && _pending.TryRemove(rid, out var tcs))
        {
            tcs.TrySetResult(reply);
            return true;
        }
        return false;
    }

    /// <summary>Asks mitmdump to shut down, killing it after <paramref name="grace"/>.</summary>
    public async Task StopAsync(TimeSpan grace)
    {
        StopRequested = true;
        var process = _process;
        if (process is not null && !SafeHasExited(process))
        {
            try
            {
                if (IsConnected)
                    await SendAsync(new Dictionary<string, object?> { ["cmd"] = "shutdown" });
            }
            catch (BackendCommandException)
            {
                // fall through to kill
            }
            try
            {
                await process.WaitForExitAsync().WaitAsync(grace);
            }
            catch (TimeoutException)
            {
                OutputReceived?.Invoke(this, "[gui] mitmdump did not exit; killing it");
                KillNow();
                try
                {
                    await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
                }
                catch (TimeoutException)
                {
                }
            }
        }
        Cleanup();
    }

    /// <summary>Synchronous emergency stop (used when the app is going down).</summary>
    public void KillNow()
    {
        StopRequested = true;
        try
        {
            if (_process is { } p && !SafeHasExited(p))
                p.Kill(entireProcessTree: true);
        }
        catch (Exception)
        {
            // ignore
        }
    }

    private void Cleanup()
    {
        _cts.Cancel();
        try { _client?.Dispose(); } catch (Exception) { /* ignore */ }
        _job?.Dispose();
        _job = null;
    }

    private static bool SafeHasExited(Process p)
    {
        try
        {
            return p.HasExited;
        }
        catch (InvalidOperationException)
        {
            return true;
        }
    }
}
