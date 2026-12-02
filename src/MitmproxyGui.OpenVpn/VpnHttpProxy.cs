using System.Net;
using System.Net.Sockets;
using System.Text;

namespace MitmproxyGui.OpenVpn;

/// <summary>
/// An HTTP proxy on 127.0.0.1 whose upstream connections go through the tunnel (CONNECT and
/// absolute-form http:// requests). It never connects directly: without a tunnel every request
/// fails with 502.
/// </summary>
public sealed class VpnHttpProxy : IAsyncDisposable
{
    private static readonly HashSet<string> HopByHop = new(StringComparer.OrdinalIgnoreCase)
    {
        "Connection", "Keep-Alive", "Proxy-Connection", "Proxy-Authorization", "Proxy-Authenticate", "TE", "Trailer", "Upgrade",
    };

    /// <summary>After one direction closed, the other one is cut when no data flowed for this long.</summary>
    private const int HalfClosedIdleMs = 60_000;

    private readonly Func<CancellationToken, Task<VpnNetwork?>> _network;
    private readonly Action<string> _log;
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _acceptLoop;
    private int _active;

    /// <param name="network">
    /// Returns the tunnel's network, waiting a little while it is (re)connecting; null when it is unavailable.
    /// </param>
    public VpnHttpProxy(Func<CancellationToken, Task<VpnNetwork?>> network, Action<string>? log = null)
    {
        _network = network;
        _log = log ?? (_ => { });
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start(512);
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    public int Port { get; }
    public int ActiveConnections => Volatile.Read(ref _active);

    public async ValueTask DisposeAsync()
    {
        _stop.Cancel();
        _listener.Stop();
        try { await _acceptLoop; } catch (Exception) { }
        _stop.Dispose();
    }

    private async Task AcceptLoopAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_stop.Token);
            }
            catch (OperationCanceledException) { return; }
            catch (ObjectDisposedException) { return; }
            catch (SocketException) { continue; }
            _ = Task.Run(() => HandleAsync(client));
        }
    }

    private async Task HandleAsync(TcpClient client)
    {
        Interlocked.Increment(ref _active);
        Stream? upstream = null;
        try
        {
            client.NoDelay = true;
            var stream = client.GetStream();
            var (head, rest) = await ReadHeadAsync(stream, _stop.Token);
            if (head is null) return;
            string[] lines = head.Split("\r\n");
            string[] requestLine = lines[0].Split(' ');
            if (requestLine.Length != 3)
            {
                await RespondAsync(stream, 400, "Bad Request", "malformed request line");
                return;
            }
            string method = requestLine[0];
            string host;
            int port;
            byte[]? forwardHead = null;
            if (method.Equals("CONNECT", StringComparison.OrdinalIgnoreCase))
            {
                if (!TrySplitAuthority(requestLine[1], out host, out port))
                {
                    await RespondAsync(stream, 400, "Bad Request", "CONNECT needs host:port");
                    return;
                }
            }
            else if (Uri.TryCreate(requestLine[1], UriKind.Absolute, out var url) && url.Scheme == Uri.UriSchemeHttp)
            {
                host = url.IdnHost;
                port = url.Port;
                forwardHead = BuildForwardHead(method, url, requestLine[2], lines.Skip(1));
            }
            else
            {
                await RespondAsync(stream, 400, "Bad Request", "only CONNECT and absolute http:// requests are supported");
                return;
            }

            string target = $"{host}:{port}";
            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token))
            {
                timeout.CancelAfter(TimeSpan.FromSeconds(30));
                var network = await _network(timeout.Token);
                if (network is null)
                {
                    await RespondAsync(stream, 502, "Bad Gateway", $"the OpenVPN tunnel is not connected; {target} was not contacted");
                    return;
                }
                try
                {
                    var addresses = await network.ResolveAsync(host, timeout.Token);
                    upstream = await network.ConnectTcpAsync(addresses[0], port, timeout.Token);
                }
                catch (Exception ex) when (!_stop.IsCancellationRequested)
                {
                    bool timedOut = ex is OperationCanceledException;
                    string reason = timedOut ? "timed out" : ex.Message;
                    _log($"OpenVPN: {target}: {reason}");
                    await RespondAsync(stream, timedOut ? 504 : 502, timedOut ? "Gateway Timeout" : "Bad Gateway",
                        $"connecting to {target} through the OpenVPN tunnel failed: {reason}");
                    return;
                }
            }

            if (forwardHead is null) await stream.WriteAsync("HTTP/1.1 200 Connection established\r\n\r\n"u8.ToArray(), _stop.Token);
            else await upstream.WriteAsync(forwardHead, _stop.Token);
            if (rest.Length > 0) await upstream.WriteAsync(rest, _stop.Token);
            await RelayAsync(client, stream, (TcpStream)upstream);
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException) { }
        finally
        {
            upstream?.Dispose();
            client.Dispose();
            Interlocked.Decrement(ref _active);
        }
    }

    /// <summary>Copies both directions, passing half-closes on; an error in either direction resets both.</summary>
    private static async Task RelayAsync(TcpClient client, NetworkStream local, TcpStream remote)
    {
        long lastActivity = Environment.TickCount64;

        async Task<bool> Copy(Stream from, Stream to, Action onEnd)
        {
            var buffer = new byte[64 * 1024];
            try
            {
                int n;
                while ((n = await from.ReadAsync(buffer)) > 0)
                {
                    await to.WriteAsync(buffer.AsMemory(0, n));
                    Volatile.Write(ref lastActivity, Environment.TickCount64);
                }
                onEnd();
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }

        var up = Copy(local, remote, remote.ShutdownWrite);
        var down = Copy(remote, local, () => client.Client.Shutdown(SocketShutdown.Send));
        var first = await Task.WhenAny(up, down);
        var other = first == up ? down : up;
        bool ok = await first;
        // One direction is finished; the other one may go on for as long as data keeps flowing
        // (a long download after the client's half-close) and is only cut when it stays idle.
        while (ok && !other.IsCompleted)
        {
            await Task.WhenAny(other, Task.Delay(TimeSpan.FromSeconds(5)));
            if (!other.IsCompleted && Environment.TickCount64 - Volatile.Read(ref lastActivity) > HalfClosedIdleMs)
                ok = false;
        }
        if (!ok || !await other)
        {
            remote.Abort();
            client.Client.Close(0);
        }
    }

    private static async Task<(string? Head, byte[] Remainder)> ReadHeadAsync(Stream stream, CancellationToken token)
    {
        var buffer = new byte[8192];
        int length = 0;
        while (true)
        {
            if (length == buffer.Length)
            {
                if (length >= 65536) return (null, []);
                Array.Resize(ref buffer, length * 2);
            }
            int n = await stream.ReadAsync(buffer.AsMemory(length), token);
            if (n == 0) return (null, []);
            length += n;
            int end = buffer.AsSpan(0, length).IndexOf("\r\n\r\n"u8);
            if (end >= 0) return (Encoding.Latin1.GetString(buffer, 0, end), buffer[(end + 4)..length]);
        }
    }

    private static byte[] BuildForwardHead(string method, Uri url, string version, IEnumerable<string> headerLines)
    {
        var head = new StringBuilder($"{method} {url.PathAndQuery} {version}\r\n");
        bool hasHost = false;
        foreach (string line in headerLines)
        {
            int colon = line.IndexOf(':');
            if (colon <= 0) continue;
            string name = line[..colon].Trim();
            if (HopByHop.Contains(name)) continue;
            if (name.Equals("Host", StringComparison.OrdinalIgnoreCase)) hasHost = true;
            head.Append(line).Append("\r\n");
        }
        if (!hasHost) head.Append("Host: ").Append(url.Authority).Append("\r\n");
        head.Append("Connection: close\r\n\r\n");
        return Encoding.Latin1.GetBytes(head.ToString());
    }

    private static bool TrySplitAuthority(string authority, out string host, out int port)
    {
        host = "";
        port = 0;
        int colon = authority.LastIndexOf(':');
        if (colon <= 0 || authority.EndsWith(']')) return false;
        host = authority[..colon].Trim('[', ']');
        return int.TryParse(authority[(colon + 1)..], out port) && port is > 0 and < 65536 && host.Length > 0;
    }

    private static async Task RespondAsync(Stream stream, int status, string reason, string message)
    {
        byte[] body = Encoding.UTF8.GetBytes(message + "\n");
        string head = $"HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n";
        try
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes(head));
            await stream.WriteAsync(body);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException) { }
    }
}
