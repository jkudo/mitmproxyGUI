using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace MitmproxyGui.OpenVpn;

/// <summary>
/// A minimal IPv4 host inside the tunnel: TCP client connections and DNS lookups over UDP, using the
/// address the server assigned. Nothing here touches the Windows network stack.
/// </summary>
public sealed class VpnNetwork : IDisposable
{
    private static readonly IPAddress[] FallbackDns = [IPAddress.Parse("1.1.1.1"), IPAddress.Parse("8.8.8.8")];

    private readonly OpenVpnClient _client;
    private readonly uint _local;
    private readonly IPAddress[] _dnsServers;
    private readonly object _lock = new();
    private readonly Dictionary<(ushort LocalPort, uint Remote, ushort RemotePort), TcpConnection> _tcp = [];
    private readonly HashSet<ushort> _tcpPorts = [];
    private readonly Dictionary<ushort, Action<uint, ushort, byte[]>> _udp = [];
    private readonly Dictionary<string, (IPAddress[] Addresses, long Expires)> _dnsCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly CancellationTokenSource _stop = new();
    private int _ipId = Random.Shared.Next(65536);

    public VpnNetwork(OpenVpnClient client)
    {
        var push = client.Push ?? throw new InvalidOperationException("the VPN is not connected");
        var local = push.LocalAddress;
        if (local is null || local.AddressFamily != AddressFamily.InterNetwork)
            throw new OpenVpnException("the server assigned no IPv4 address");
        _client = client;
        _local = ToUInt32(local);
        LocalAddress = local;
        Mss = Math.Max(536, client.MaxPacketSize - 40);
        var dns = push.DnsServers.Where(a => a.AddressFamily == AddressFamily.InterNetwork).ToArray();
        _dnsServers = dns.Length > 0 ? dns : FallbackDns;
        client.PacketReceived += OnPacket;
        _ = Task.Run(TimerLoopAsync);
    }

    public IPAddress LocalAddress { get; }
    public int Mss { get; }
    public IReadOnlyList<IPAddress> DnsServers => _dnsServers;

    public int ConnectionCount
    {
        get { lock (_lock) return _tcp.Count; }
    }

    /// <summary>Opens a TCP connection through the tunnel.</summary>
    public async Task<Stream> ConnectTcpAsync(IPAddress address, int port, CancellationToken token)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork)
            throw new OpenVpnException("only IPv4 destinations can be reached through the VPN");
        uint remote = ToUInt32(address);
        TcpConnection connection;
        lock (_lock)
        {
            ushort localPort = AllocatePort(_tcpPorts.Contains);
            connection = new TcpConnection(this, localPort, remote, (ushort)port, Mss);
            _tcp[(localPort, remote, (ushort)port)] = connection;
            _tcpPorts.Add(localPort);
        }
        try
        {
            await connection.ConnectAsync(token);
            return new TcpStream(connection);
        }
        catch
        {
            connection.Abort(new IOException("connect failed"));
            throw;
        }
    }

    /// <summary>Resolves a host name to IPv4 addresses with the DNS servers inside the tunnel.</summary>
    public async Task<IPAddress[]> ResolveAsync(string host, CancellationToken token)
    {
        if (IPAddress.TryParse(host.Trim('[', ']'), out var literal)) return [literal];
        string name = new IdnMapping().GetAscii(host.TrimEnd('.'));
        lock (_lock)
        {
            if (_dnsCache.TryGetValue(name, out var cached) && cached.Expires > Environment.TickCount64) return cached.Addresses;
        }
        for (int attempt = 0; attempt < 2; attempt++)
        {
            foreach (var server in _dnsServers)
            {
                if (await QueryAsync(server, name, token) is not { } result) continue; // timed out: next server
                lock (_lock) _dnsCache[name] = (result.Addresses, Environment.TickCount64 + Math.Clamp(result.Ttl, 30, 600) * 1000L);
                return result.Addresses;
            }
        }
        throw new OpenVpnException($"DNS lookup of {host} timed out");
    }

    public void Dispose()
    {
        _stop.Cancel();
        _client.PacketReceived -= OnPacket;
        TcpConnection[] connections;
        lock (_lock)
        {
            connections = [.. _tcp.Values];
            _tcp.Clear();
            _tcpPorts.Clear();
        }
        foreach (var connection in connections) connection.Drop(new IOException("the VPN connection was closed"));
    }

    // ------------------------------------------------------------ packets in

    private void OnPacket(byte[] packet)
    {
        if (packet.Length < 20 || packet[0] >> 4 != 4) return;
        int headerLength = (packet[0] & 0x0F) * 4;
        int total = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(2));
        if (headerLength < 20 || total < headerLength || total > packet.Length) return;
        if ((BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(6)) & 0x3FFF) != 0) return; // IP fragments are not reassembled
        if (BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan(16)) != _local) return;
        uint source = BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan(12));
        var payload = packet.AsSpan(headerLength, total - headerLength);
        if (packet[9] == 6) OnTcp(source, payload);
        else if (packet[9] == 17) OnUdp(source, payload);
    }

    private void OnTcp(uint source, ReadOnlySpan<byte> segment)
    {
        if (segment.Length < 20) return;
        int dataOffset = (segment[12] >> 4) * 4;
        if (dataOffset < 20 || dataOffset > segment.Length) return;
        int? mss = null, scale = null;
        var options = segment[20..dataOffset];
        for (int i = 0; i < options.Length;)
        {
            byte kind = options[i];
            if (kind == 0) break;
            if (kind == 1)
            {
                i++;
                continue;
            }
            if (i + 1 >= options.Length) break;
            int length = options[i + 1];
            if (length < 2 || i + length > options.Length) break;
            if (kind == 2 && length == 4) mss = BinaryPrimitives.ReadUInt16BigEndian(options[(i + 2)..]);
            else if (kind == 3 && length == 3) scale = options[i + 2];
            i += length;
        }
        var header = new TcpHeader(
            BinaryPrimitives.ReadUInt16BigEndian(segment),
            BinaryPrimitives.ReadUInt16BigEndian(segment[2..]),
            BinaryPrimitives.ReadUInt32BigEndian(segment[4..]),
            BinaryPrimitives.ReadUInt32BigEndian(segment[8..]),
            segment[13],
            BinaryPrimitives.ReadUInt16BigEndian(segment[14..]),
            mss, scale);
        var data = segment[dataOffset..];

        TcpConnection? connection;
        lock (_lock) _tcp.TryGetValue((header.DestinationPort, source, header.SourcePort), out connection);
        if (connection is not null)
        {
            connection.OnSegment(header, data);
        }
        else if (!header.Has(TcpHeader.Rst))
        {
            // Unknown connection (e.g. already closed): reset it so the server stops sending.
            uint length = (uint)data.Length + (header.Has(TcpHeader.Syn) ? 1u : 0) + (header.Has(TcpHeader.Fin) ? 1u : 0);
            if (header.Has(TcpHeader.AckFlag))
                SendTcp(header.DestinationPort, source, header.SourcePort, header.Ack, 0, TcpHeader.Rst, 0, default, default);
            else
                SendTcp(header.DestinationPort, source, header.SourcePort, 0, header.Seq + length, TcpHeader.Rst | TcpHeader.AckFlag, 0, default, default);
        }
    }

    private void OnUdp(uint source, ReadOnlySpan<byte> datagram)
    {
        if (datagram.Length < 8) return;
        ushort sourcePort = BinaryPrimitives.ReadUInt16BigEndian(datagram);
        ushort destinationPort = BinaryPrimitives.ReadUInt16BigEndian(datagram[2..]);
        int length = Math.Clamp(BinaryPrimitives.ReadUInt16BigEndian(datagram[4..]), 8, datagram.Length);
        Action<uint, ushort, byte[]>? handler;
        lock (_lock) _udp.TryGetValue(destinationPort, out handler);
        handler?.Invoke(source, sourcePort, datagram[8..length].ToArray());
    }

    private async Task TimerLoopAsync()
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(20));
        try
        {
            while (await timer.WaitForNextTickAsync(_stop.Token))
            {
                TcpConnection[] connections;
                lock (_lock) connections = [.. _tcp.Values];
                long now = Environment.TickCount64;
                foreach (var connection in connections)
                {
                    connection.OnTimer(now);
                    if (!connection.IsClosed) continue;
                    lock (_lock)
                    {
                        _tcp.Remove((connection.LocalPort, connection.RemoteAddress, connection.RemotePort));
                        _tcpPorts.Remove(connection.LocalPort);
                    }
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    // ------------------------------------------------------------ packets out

    internal void SendTcp(ushort localPort, uint remote, ushort remotePort, uint seq, uint ack, byte flags, ushort window,
        ReadOnlySpan<byte> options, ReadOnlySpan<byte> data)
    {
        int tcpLength = 20 + options.Length + data.Length;
        var packet = NewIpPacket(remote, 6, tcpLength);
        var tcp = packet.AsSpan(20);
        BinaryPrimitives.WriteUInt16BigEndian(tcp, localPort);
        BinaryPrimitives.WriteUInt16BigEndian(tcp[2..], remotePort);
        BinaryPrimitives.WriteUInt32BigEndian(tcp[4..], seq);
        BinaryPrimitives.WriteUInt32BigEndian(tcp[8..], ack);
        tcp[12] = (byte)((20 + options.Length) / 4 << 4);
        tcp[13] = flags;
        BinaryPrimitives.WriteUInt16BigEndian(tcp[14..], window);
        options.CopyTo(tcp[20..]);
        data.CopyTo(tcp[(20 + options.Length)..]);
        BinaryPrimitives.WriteUInt16BigEndian(tcp[16..], Checksum(tcp, PseudoHeaderSum(remote, 6, tcpLength)));
        Transmit(packet);
    }

    private void SendUdp(ushort localPort, uint remote, ushort remotePort, ReadOnlySpan<byte> payload)
    {
        int udpLength = 8 + payload.Length;
        var packet = NewIpPacket(remote, 17, udpLength);
        var udp = packet.AsSpan(20);
        BinaryPrimitives.WriteUInt16BigEndian(udp, localPort);
        BinaryPrimitives.WriteUInt16BigEndian(udp[2..], remotePort);
        BinaryPrimitives.WriteUInt16BigEndian(udp[4..], (ushort)udpLength);
        payload.CopyTo(udp[8..]);
        ushort sum = Checksum(udp, PseudoHeaderSum(remote, 17, udpLength));
        BinaryPrimitives.WriteUInt16BigEndian(udp[6..], sum == 0 ? (ushort)0xFFFF : sum);
        Transmit(packet);
    }

    private byte[] NewIpPacket(uint remote, byte protocol, int payloadLength)
    {
        var packet = new byte[20 + payloadLength];
        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2), (ushort)packet.Length);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4), (ushort)Interlocked.Increment(ref _ipId));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(6), 0x4000); // don't fragment
        packet[8] = 64;
        packet[9] = protocol;
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(12), _local);
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(16), remote);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10), Checksum(packet.AsSpan(0, 20), 0));
        return packet;
    }

    private void Transmit(byte[] packet)
    {
        try
        {
            _client.SendPacket(packet);
        }
        catch (InvalidOperationException) { } // includes ObjectDisposedException: the tunnel is gone
        catch (OpenVpnException) { }
    }

    private uint PseudoHeaderSum(uint remote, byte protocol, int length) =>
        (_local >> 16) + (_local & 0xFFFF) + (remote >> 16) + (remote & 0xFFFF) + protocol + (uint)length;

    private static ushort Checksum(ReadOnlySpan<byte> data, uint sum)
    {
        int i = 0;
        for (; i + 1 < data.Length; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(data[i..]);
        if (i < data.Length) sum += (uint)data[i] << 8;
        while (sum >> 16 != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    private static ushort AllocatePort(Func<ushort, bool> inUse)
    {
        for (int i = 0; i < 1000; i++)
        {
            ushort port = (ushort)Random.Shared.Next(49152, 65536);
            if (!inUse(port)) return port;
        }
        throw new OpenVpnException("no free local port");
    }

    private static uint ToUInt32(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[4];
        address.TryWriteBytes(bytes, out _);
        return BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }

    // ------------------------------------------------------------ DNS

    /// <summary>One A query; null if the server did not answer in time.</summary>
    private async Task<(IPAddress[] Addresses, int Ttl)?> QueryAsync(IPAddress server, string name, CancellationToken token)
    {
        uint serverAddress = ToUInt32(server);
        ushort id = (ushort)Random.Shared.Next(1, 65536);
        var answer = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        ushort port;
        lock (_lock)
        {
            port = AllocatePort(_udp.ContainsKey);
            _udp[port] = (source, sourcePort, payload) =>
            {
                if (source == serverAddress && sourcePort == 53 && payload.Length >= 12 && BinaryPrimitives.ReadUInt16BigEndian(payload) == id)
                    answer.TrySetResult(payload);
            };
        }
        try
        {
            SendUdp(port, serverAddress, 53, BuildQuery(id, name));
            byte[] response;
            try
            {
                response = await answer.Task.WaitAsync(TimeSpan.FromSeconds(2), token);
            }
            catch (TimeoutException)
            {
                return null;
            }
            return ParseResponse(response, name);
        }
        finally
        {
            lock (_lock) _udp.Remove(port);
        }
    }

    private static byte[] BuildQuery(ushort id, string name)
    {
        var query = new List<byte> { (byte)(id >> 8), (byte)id, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
        foreach (string label in name.Split('.'))
        {
            if (label.Length is 0 or > 63) throw new OpenVpnException($"invalid host name '{name}'");
            query.Add((byte)label.Length);
            query.AddRange(Encoding.ASCII.GetBytes(label));
        }
        query.AddRange([0, 0, 1, 0, 1]); // root, QTYPE A, QCLASS IN
        return [.. query];
    }

    private static (IPAddress[], int) ParseResponse(byte[] message, string name)
    {
        int rcode = message[3] & 0x0F;
        if (rcode == 3) throw new OpenVpnException($"host not found: {name}");
        if (rcode != 0) throw new OpenVpnException($"DNS lookup of {name} failed (code {rcode})");
        int questions = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(4));
        int answers = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(6));
        int p = 12;
        for (int i = 0; i < questions; i++) p = SkipName(message, p) + 4;
        var addresses = new List<IPAddress>();
        int ttl = int.MaxValue;
        for (int i = 0; i < answers && p + 10 <= message.Length; i++)
        {
            p = SkipName(message, p);
            if (p + 10 > message.Length) break;
            int type = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(p));
            int recordTtl = (int)Math.Min(BinaryPrimitives.ReadUInt32BigEndian(message.AsSpan(p + 4)), int.MaxValue);
            int length = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(p + 8));
            if (type == 1 && length == 4 && p + 14 <= message.Length)
            {
                addresses.Add(new IPAddress(message.AsSpan(p + 10, 4)));
                ttl = Math.Min(ttl, recordTtl);
            }
            p += 10 + length;
        }
        if (addresses.Count == 0) throw new OpenVpnException($"{name} has no IPv4 address");
        return ([.. addresses], ttl);
    }

    private static int SkipName(byte[] message, int p)
    {
        while (p < message.Length)
        {
            int length = message[p];
            if (length == 0) return p + 1;
            if ((length & 0xC0) == 0xC0) return p + 2;
            p += length + 1;
        }
        return p;
    }
}
