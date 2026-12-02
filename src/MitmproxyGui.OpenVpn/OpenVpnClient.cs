using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Channels;

namespace MitmproxyGui.OpenVpn;

/// <summary>
/// A user-space OpenVPN client (UDP, optional tls-auth, AES-GCM data channel). It creates no network
/// adapter and needs no administrator rights: decrypted IP packets arrive through
/// <see cref="PacketReceived"/> and IP packets are sent with <see cref="SendPacket"/>.
/// </summary>
public sealed class OpenVpnClient : IAsyncDisposable
{
    private const int SendWindow = 4;
    private const int MaxAcksPerPacket = 8;
    private const int MaxTlsChunk = 1100;
    private const int InitialRetransmitMs = 2000;
    private const int MaxRetransmitMs = 16000;
    private const int KeyId = 0;

    private readonly OvpnConfig _config;
    private readonly string? _username;
    private readonly string? _password;
    private readonly Action<string> _log;
    private readonly IControlWrap _wrap;
    private readonly X509Certificate2Collection _caCertificates = [];
    private readonly byte[] _localSessionId = RandomNumberGenerator.GetBytes(8);
    private readonly CancellationTokenSource _stop = new();
    private readonly object _lock = new();

    // reliable control channel
    private readonly SortedDictionary<uint, Outgoing> _inFlight = [];
    private readonly Queue<Outgoing> _waiting = new();
    private readonly Dictionary<uint, (byte Opcode, byte[] Payload)> _outOfOrder = [];
    private readonly List<uint> _pendingAcks = [];
    private readonly Channel<byte[]> _tlsIncoming = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions { SingleReader = true });
    private readonly TaskCompletionSource _serverReset = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly SemaphoreSlim _tlsWriteLock = new(1, 1);
    private byte[]? _remoteSessionId;
    private uint _nextSendId;
    private uint _nextReceiveId;
    private bool _ackServerReset;
    private int _badControlPackets;

    private Socket? _socket;
    private SslStream? _tls;
    private X509Certificate2? _clientCertificate;
    private TaskCompletionSource<PushReply>? _pushReply;
    private readonly List<string> _pushOptions = [];
    private DataChannel? _data;
    private DataFraming? _framing;
    private Task? _receiveLoop;
    private Task? _timerLoop;
    private Task? _messageLoop;
    private long _lastDataSent;
    private long _lastReceived;
    private int _pingSeconds;
    private int _pingRestartSeconds;
    private Exception? _fault;

    private readonly int _attempt;

    /// <param name="attempt">Number of this connection attempt; selects which 'remote' of the configuration is used.</param>
    public OpenVpnClient(OvpnConfig config, string? username, string? password, Action<string>? log = null, int attempt = 0)
    {
        _attempt = attempt;
        var problems = config.Validate().ToList();
        if (problems.Count > 0) throw new OpenVpnException("unsupported configuration: " + string.Join("; ", problems));
        if (config.AuthUserPass && string.IsNullOrEmpty(username)) throw new OpenVpnException("the configuration requires a user name and password");
        _config = config;
        _username = config.AuthUserPass ? username : null;
        _password = config.AuthUserPass ? password : null;
        _log = log ?? (_ => { });
        _wrap = config.TlsAuthKey is { } key ? new TlsAuthWrap(key, config.KeyDirection, config.Auth) : new PlainControlWrap();
        _caCertificates.ImportFromPem(config.CaPem!);
        if (_caCertificates.Count == 0) throw new OpenVpnException("the <ca> block contains no certificate");
    }

    /// <summary>A decrypted IP packet from the VPN. Raised on the receive thread; keep handlers short.</summary>
    public event Action<byte[]>? PacketReceived;

    /// <summary>The connection failed after it was established (server gone, restart requested, ...).</summary>
    public event Action<Exception>? Faulted;

    public PushReply? Push { get; private set; }
    public string? TlsDescription { get; private set; }
    public string? DataCipher => _data?.Cipher;
    public IPEndPoint? ServerEndPoint { get; private set; }
    public long DroppedDataPackets => (_data?.DroppedPackets ?? 0) + (_framing?.UnsupportedPackets ?? 0);

    /// <summary>
    /// Largest IP packet that can be sent without --fragment splitting it (also the basis for the TCP MSS).
    /// </summary>
    public int MaxPacketSize
    {
        get
        {
            int mtu = Push?.TunMtu ?? _config.TunMtu;
            if (_config.MssFix is int mss && mss > 0) mtu = Math.Min(mtu, mss - 60);
            if (_config.Fragment is int fragment) mtu = Math.Min(mtu, fragment - 60);
            return mtu;
        }
    }

    public async Task<PushReply> ConnectAsync(CancellationToken cancellationToken = default)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _stop.Token);
        linked.CancelAfter(TimeSpan.FromSeconds(60));
        var token = linked.Token;
        try
        {
            _clientCertificate = LoadClientCertificate();

            // one remote per attempt: a later attempt moves on to the next server of the list
            var remotes = _config.Remotes.Where(r => r.Protocol == "udp").ToList();
            var remote = remotes[(int)((uint)_attempt % (uint)remotes.Count)];
            var addresses = await Dns.GetHostAddressesAsync(remote.Host, AddressFamily.InterNetwork, token);
            if (addresses.Length == 0) throw new OpenVpnException($"cannot resolve {remote.Host}");
            ServerEndPoint = new IPEndPoint(addresses[Random.Shared.Next(addresses.Length)], remote.Port);
            _log($"Connecting to {ServerEndPoint} (UDP)");

            _socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            if (OperatingSystem.IsWindows())
            {
                // Do not let an ICMP "port unreachable" break the socket (SIO_UDP_CONNRESET off).
                _socket.IOControl(unchecked((int)0x9800000C), new byte[4], null);
            }
            _socket.Connect(ServerEndPoint);
            _lastReceived = Environment.TickCount64;
            _receiveLoop = Task.Run(ReceiveLoopAsync);
            _timerLoop = Task.Run(TimerLoopAsync);

            lock (_lock) SendReliable(Op.ControlHardResetClientV2, []);
            await _serverReset.Task.WaitAsync(token);
            _log("Server answered; TLS handshake");

            _tls = new SslStream(new ControlStream(this), leaveInnerStreamOpen: false);
            await _tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = string.Empty,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                ClientCertificates = _clientCertificate is null ? null : [_clientCertificate],
                LocalCertificateSelectionCallback = (_, _, _, _, _) => _clientCertificate!,
                RemoteCertificateValidationCallback = ValidateServerCertificate,
            }, token);
            TlsDescription = $"{_tls.SslProtocol}, {_tls.NegotiatedCipherSuite}";
            _log($"TLS established ({TlsDescription}); exchanging keys");

            var source = new KeySource();
            await WriteTlsAsync(KeyExchange.BuildClientMessage(source, OptionsString(), _username, _password, PeerInfo()), token);
            var buffer = new byte[16384];
            int read = await _tls.ReadAsync(buffer, token);
            if (read == 0) throw new OpenVpnException("the server closed the connection during the key exchange");
            var server = KeyExchange.ParseServerMessage(buffer.AsSpan(0, read));
            byte[] keys = KeyExchange.DeriveDataKeys(source, server, _localSessionId, _remoteSessionId!);

            _pushReply = new TaskCompletionSource<PushReply>(TaskCreationOptions.RunContinuationsAsynchronously);
            if (_fault is { } early) throw early;
            _messageLoop = Task.Run(MessageLoopAsync);
            var push = await RequestPushAsync(token);

            string cipher = push.Cipher ?? _config.Cipher ?? "AES-256-GCM";
            _framing = new DataFraming(push.Compression ?? _config.Compression, FragmentPayload(push.PeerId is not null));
            _data = new DataChannel(cipher, keys, KeyId, push.PeerId);
            _pingSeconds = push.Ping ?? 10;
            _pingRestartSeconds = push.PingRestart ?? 120;
            Push = push;
            _log($"Connected: {push.LocalAddress} via {cipher}");
            return push;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw _fault ?? new OpenVpnException(_remoteSessionId is null
                ? "no answer from the server (check the address, the firewall and the tls-auth key)"
                : "the connection timed out");
        }
        catch (AuthenticationException ex)
        {
            throw new OpenVpnException("TLS handshake failed: " + ex.Message, ex);
        }
        catch (Exception ex) when (_fault is not null && ex is not OpenVpnException)
        {
            throw _fault as OpenVpnException ?? new OpenVpnException(_fault.Message, ex);
        }
    }

    /// <summary>Sends one IP packet through the tunnel.</summary>
    public void SendPacket(ReadOnlySpan<byte> packet)
    {
        if (_data is null || _framing is null) throw new InvalidOperationException("not connected");
        SendDataPayload(packet);
    }

    public async ValueTask DisposeAsync()
    {
        if (_data is not null && _fault is null)
        {
            try
            {
                // explicit-exit-notify: lets the server release the session right away.
                SendDataPayload([.. Magic.Occ, Magic.OccExit]);
            }
            catch (Exception) { }
        }
        _stop.Cancel();
        _tlsIncoming.Writer.TryComplete();
        _socket?.Dispose();
        foreach (var task in new[] { _receiveLoop, _timerLoop, _messageLoop })
        {
            if (task is null) continue;
            try { await task.WaitAsync(TimeSpan.FromSeconds(2)); } catch (Exception) { }
        }
        _tls?.Dispose();
        _data?.Dispose();
        _clientCertificate?.Dispose();
        _stop.Dispose();
    }

    // ---------------------------------------------------------------- reliable control channel

    private sealed class Outgoing(byte opcode, uint id, byte[] payload)
    {
        public byte Opcode { get; } = opcode;
        public uint Id { get; } = id;
        public byte[] Payload { get; } = payload;
        public long LastSent;
        public int TimeoutMs;
    }

    /// <summary>Queues a control message; must hold _lock.</summary>
    private void SendReliable(byte opcode, byte[] payload)
    {
        var message = new Outgoing(opcode, _nextSendId++, payload);
        if (_inFlight.Count < SendWindow) Transmit(message);
        else _waiting.Enqueue(message);
    }

    private void Transmit(Outgoing message)
    {
        message.TimeoutMs = message.TimeoutMs == 0 ? InitialRetransmitMs : Math.Min(message.TimeoutMs * 2, MaxRetransmitMs);
        message.LastSent = Environment.TickCount64;
        _inFlight[message.Id] = message;
        SendRaw(BuildControlPacket(message.Opcode, message.Id, message.Payload));
    }

    /// <summary>Body: [ack count][acked ids][remote session id][message id][payload]; must hold _lock.</summary>
    private byte[] BuildControlPacket(byte opcode, uint? messageId, ReadOnlySpan<byte> payload)
    {
        var acks = _pendingAcks.Take(MaxAcksPerPacket).ToList();
        _pendingAcks.RemoveRange(0, acks.Count);
        // A server that keeps no state before the three-way handshake completes (OpenVPN 2.6) only
        // accepts our first TLS packets if they acknowledge its reset, so keep repeating that ack.
        if (acks.Count == 0 && _ackServerReset && opcode == Op.ControlV1) acks.Add(0);

        int length = 1 + acks.Count * 4 + (acks.Count > 0 ? 8 : 0) + (messageId.HasValue ? 4 : 0) + payload.Length;
        var body = new byte[length];
        int p = 0;
        body[p++] = (byte)acks.Count;
        foreach (uint ack in acks)
        {
            BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(p), ack);
            p += 4;
        }
        if (acks.Count > 0)
        {
            _remoteSessionId.AsSpan().CopyTo(body.AsSpan(p, 8));
            p += 8;
        }
        if (messageId is uint id)
        {
            BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(p), id);
            p += 4;
        }
        payload.CopyTo(body.AsSpan(p));
        return _wrap.Wrap(Op.Header(opcode, KeyId), _localSessionId, body);
    }

    private void FlushAcks()
    {
        while (_pendingAcks.Count > 0) SendRaw(BuildControlPacket(Op.AckV1, null, []));
    }

    private void SendRaw(byte[] packet)
    {
        try
        {
            _socket?.Send(packet);
        }
        catch (SocketException ex)
        {
            _log("Send failed: " + ex.Message);
        }
        catch (ObjectDisposedException) { }
    }

    private void HandleControl(ReadOnlySpan<byte> packet)
    {
        byte opcode = Op.Opcode(packet[0]);
        int bodyOffset = _wrap.Unwrap(packet);
        if (bodyOffset < 0)
        {
            if (Interlocked.Increment(ref _badControlPackets) <= 3) _log("Dropped a control packet that failed authentication");
            return;
        }
        var sessionId = packet.Slice(1, 8);
        var body = packet[bodyOffset..];

        lock (_lock)
        {
            if (_remoteSessionId is null)
            {
                if (opcode != Op.ControlHardResetServerV2) return;
                _remoteSessionId = sessionId.ToArray();
            }
            else if (!sessionId.SequenceEqual(_remoteSessionId))
            {
                return;
            }

            if (body.Length < 1) return;
            int ackCount = body[0];
            int p = 1;
            if (body.Length < p + ackCount * 4 + (ackCount > 0 ? 8 : 0)) return;
            for (int i = 0; i < ackCount; i++, p += 4)
                _inFlight.Remove(BinaryPrimitives.ReadUInt32BigEndian(body[p..]));
            if (ackCount > 0)
            {
                if (!body.Slice(p, 8).SequenceEqual(_localSessionId)) return;
                p += 8;
            }
            while (_inFlight.Count < SendWindow && _waiting.TryDequeue(out var next)) Transmit(next);

            if (opcode == Op.ControlSoftResetV1)
            {
                // Key renegotiation is not implemented. Without an answer the server drops the
                // session a little later, so reconnect right away instead of stalling until then.
                Fault(new OpenVpnException("the server requested new keys (renegotiation); reconnecting"));
                return;
            }
            if (opcode == Op.AckV1 || body.Length < p + 4) return;
            uint messageId = BinaryPrimitives.ReadUInt32BigEndian(body[p..]);
            byte[] payload = body[(p + 4)..].ToArray();
            if (!_pendingAcks.Contains(messageId)) _pendingAcks.Add(messageId);

            if (messageId == _nextReceiveId)
            {
                Deliver(opcode, payload);
                _nextReceiveId++;
                while (_outOfOrder.Remove(_nextReceiveId, out var queued))
                {
                    Deliver(queued.Opcode, queued.Payload);
                    _nextReceiveId++;
                }
            }
            else if (messageId > _nextReceiveId && messageId - _nextReceiveId < 64)
            {
                _outOfOrder[messageId] = (opcode, payload);
            }
            FlushAcks();
        }
    }

    private void Deliver(byte opcode, byte[] payload)
    {
        switch (opcode)
        {
            case Op.ControlHardResetServerV2:
                _ackServerReset = true;
                _serverReset.TrySetResult();
                break;
            case Op.ControlV1:
                _ackServerReset = false;
                _tlsIncoming.Writer.TryWrite(payload);
                break;
        }
    }

    /// <summary>Bridges SslStream to the reliable control channel.</summary>
    private sealed class ControlStream(OpenVpnClient owner) : Stream
    {
        private byte[] _current = [];
        private int _offset;

        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count) =>
            ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            while (_offset >= _current.Length)
            {
                if (!await owner._tlsIncoming.Reader.WaitToReadAsync(cancellationToken)) return 0;
                if (owner._tlsIncoming.Reader.TryRead(out var next))
                {
                    _current = next;
                    _offset = 0;
                }
            }
            int n = Math.Min(buffer.Length, _current.Length - _offset);
            _current.AsSpan(_offset, n).CopyTo(buffer.Span);
            _offset += n;
            return n;
        }

        public override void Write(byte[] buffer, int offset, int count) => owner.SendTlsBytes(buffer.AsSpan(offset, count));
        public override void Write(ReadOnlySpan<byte> buffer) => owner.SendTlsBytes(buffer);

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            owner.SendTlsBytes(buffer.AsSpan(offset, count));
            return Task.CompletedTask;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            owner.SendTlsBytes(buffer.Span);
            return ValueTask.CompletedTask;
        }
    }

    private void SendTlsBytes(ReadOnlySpan<byte> data)
    {
        lock (_lock)
        {
            for (int offset = 0; offset < data.Length; offset += MaxTlsChunk)
                SendReliable(Op.ControlV1, data.Slice(offset, Math.Min(MaxTlsChunk, data.Length - offset)).ToArray());
        }
    }

    // ---------------------------------------------------------------- loops

    private async Task ReceiveLoopAsync()
    {
        var buffer = new byte[65536];
        while (!_stop.IsCancellationRequested)
        {
            int n;
            try
            {
                n = await _socket!.ReceiveAsync(buffer, SocketFlags.None, _stop.Token);
            }
            catch (OperationCanceledException) { return; }
            catch (ObjectDisposedException) { return; }
            catch (SocketException ex)
            {
                _log("Receive failed: " + ex.Message);
                continue;
            }
            if (n < 1) continue;
            Volatile.Write(ref _lastReceived, Environment.TickCount64);
            try
            {
                if (Op.IsData(Op.Opcode(buffer[0]))) HandleData(buffer.AsSpan(0, n));
                else HandleControl(buffer.AsSpan(0, n));
            }
            catch (Exception ex)
            {
                _log("Error while processing a packet: " + ex.Message);
            }
        }
    }

    private async Task TimerLoopAsync()
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(250));
        try
        {
            while (await timer.WaitForNextTickAsync(_stop.Token))
            {
                long now = Environment.TickCount64;
                lock (_lock)
                {
                    foreach (var message in _inFlight.Values.ToArray())
                        if (now - message.LastSent >= message.TimeoutMs) Transmit(message);
                    FlushAcks();
                }
                if (_data is null) continue;
                if (_pingSeconds > 0 && now - Volatile.Read(ref _lastDataSent) >= _pingSeconds * 1000L)
                    SendDataPayload(Magic.Ping);
                if (_pingRestartSeconds > 0 && now - Volatile.Read(ref _lastReceived) >= _pingRestartSeconds * 1000L)
                    Fault(new OpenVpnException($"no packets from the server for {_pingRestartSeconds} s"));
            }
        }
        catch (OperationCanceledException) { }
    }

    /// <summary>Reads the text messages the server sends over TLS after the key exchange.</summary>
    private async Task MessageLoopAsync()
    {
        var buffer = new byte[16384];
        var pending = new StringBuilder();
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                int n = await _tls!.ReadAsync(buffer, _stop.Token);
                if (n == 0)
                {
                    Fault(new OpenVpnException("the server closed the control channel"));
                    return;
                }
                pending.Append(Encoding.UTF8.GetString(buffer, 0, n));
                string text = pending.ToString();
                int end;
                while ((end = text.IndexOf('\0')) >= 0)
                {
                    HandleServerMessage(text[..end]);
                    text = text[(end + 1)..];
                }
                pending.Clear().Append(text);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception) when (_stop.IsCancellationRequested || _fault is not null) { }
        catch (Exception ex)
        {
            Fault(new OpenVpnException("control channel failed: " + ex.Message, ex));
        }
    }

    private void HandleServerMessage(string message)
    {
        if (message.StartsWith("PUSH_REPLY", StringComparison.Ordinal))
        {
            var options = message.Split(',').Skip(1).ToList();
            _pushOptions.AddRange(options.Where(o => !o.StartsWith("push-continuation", StringComparison.Ordinal)));
            if (options.Any(o => o.Trim() == "push-continuation 2")) return;
            try
            {
                _pushReply?.TrySetResult(PushReply.Parse(_pushOptions));
            }
            catch (OpenVpnException ex)
            {
                _pushReply?.TrySetException(ex);
            }
        }
        else if (message.StartsWith("AUTH_FAILED", StringComparison.Ordinal))
        {
            string reason = message.Length > 12 ? " - server says: " + message[12..] : " (no reason given by the server)";
            Fault(new OpenVpnAuthenticationException("authentication failed" + reason));
        }
        else if (message.StartsWith("AUTH_PENDING", StringComparison.Ordinal))
        {
            _log("The server is waiting for additional authentication");
        }
        else if (message.StartsWith("RESTART", StringComparison.Ordinal) || message.StartsWith("HALT", StringComparison.Ordinal))
        {
            Fault(new OpenVpnException("the server ended the session: " + message));
        }
        else if (message.Length > 0)
        {
            _log("Server message: " + message);
        }
    }

    private async Task<PushReply> RequestPushAsync(CancellationToken token)
    {
        while (true)
        {
            await WriteTlsAsync("PUSH_REQUEST\0"u8.ToArray(), token);
            var done = await Task.WhenAny(_pushReply!.Task, Task.Delay(3000, token));
            if (done == _pushReply.Task) return await _pushReply.Task;
            token.ThrowIfCancellationRequested();
        }
    }

    private async Task WriteTlsAsync(byte[] data, CancellationToken token)
    {
        await _tlsWriteLock.WaitAsync(token);
        try
        {
            await _tls!.WriteAsync(data, token);
            await _tls.FlushAsync(token);
        }
        finally
        {
            _tlsWriteLock.Release();
        }
    }

    private void Fault(Exception ex)
    {
        if (Interlocked.CompareExchange(ref _fault, ex, null) is not null) return;
        _log("Error: " + ex.Message);
        _tlsIncoming.Writer.TryComplete(ex);
        _serverReset.TrySetException(ex);
        _pushReply?.TrySetException(ex);
        if (_data is not null) Faulted?.Invoke(ex);
    }

    // ---------------------------------------------------------------- data channel

    private void HandleData(ReadOnlySpan<byte> packet)
    {
        var data = _data;
        var framing = _framing;
        if (data is null || framing is null) return;
        byte[]? plaintext = data.Decrypt(packet);
        if (plaintext is null) return;
        byte[]? payload = framing.Unframe(plaintext);
        if (payload is null) return;
        if (payload.AsSpan().SequenceEqual(Magic.Ping)) return;
        if (payload.Length > 16 && payload.AsSpan(0, 16).SequenceEqual(Magic.Occ))
        {
            if (payload[16] == Magic.OccExit) Fault(new OpenVpnException("the server closed the session"));
            return;
        }
        PacketReceived?.Invoke(payload);
    }

    private void SendDataPayload(ReadOnlySpan<byte> payload)
    {
        var data = _data!;
        foreach (byte[] piece in _framing!.Frame(payload)) SendRaw(data.Encrypt(piece));
        Volatile.Write(ref _lastDataSent, Environment.TickCount64);
    }

    private int? FragmentPayload(bool peerIdHeader)
    {
        if (_config.Fragment is not int fragment) return null;
        int overhead = (peerIdHeader ? 4 : 1) + 4 + 16 + 4 + 28;
        return (fragment - overhead) & ~3;
    }

    // ---------------------------------------------------------------- certificates and handshake data

    private X509Certificate2? LoadClientCertificate()
    {
        if (_config.CertPem is null || _config.KeyPem is null) return null;
        try
        {
            using var pem = X509Certificate2.CreateFromPem(_config.CertPem, _config.KeyPem);
            // Windows TLS (SChannel) cannot use an ephemeral key; a PKCS#12 round trip stores it properly.
            return X509CertificateLoader.LoadPkcs12(pem.Export(X509ContentType.Pkcs12), null);
        }
        catch (CryptographicException ex)
        {
            throw new OpenVpnException("cannot load the client certificate / key: " + ex.Message, ex);
        }
    }

    private bool ValidateServerCertificate(object sender, X509Certificate? certificate, X509Chain? presented, SslPolicyErrors errors)
    {
        if (certificate is null)
        {
            _log("The server sent no certificate");
            return false;
        }
        var server = certificate as X509Certificate2 ?? X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.AddRange(_caCertificates);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        if (presented is not null)
            foreach (var element in presented.ChainElements) chain.ChainPolicy.ExtraStore.Add(element.Certificate);
        if (!chain.Build(server))
        {
            _log("Server certificate rejected: " + string.Join("; ", chain.ChainStatus.Select(s => s.StatusInformation.Trim())));
            return false;
        }
        if (_config.RequireNsCertTypeServer && !IsUsableAsTlsServer(server))
        {
            _log("Server certificate rejected: it is not allowed to act as a TLS server (ns-cert-type server)");
            return false;
        }
        if (_config.RequireServerEku && !server.Extensions.OfType<X509EnhancedKeyUsageExtension>()
                .Any(e => e.EnhancedKeyUsages.Cast<Oid>().Any(o => o.Value == "1.3.6.1.5.5.7.3.1")))
        {
            _log("Server certificate rejected: no TLS server usage (remote-cert-tls server)");
            return false;
        }
        if (_config.VerifyX509Name is { } expected && !MatchesName(server, expected, _config.VerifyX509Type))
        {
            _log("Server certificate rejected: the name does not match verify-x509-name");
            return false;
        }
        return true;
    }

    /// <summary>
    /// The "SSL server" purpose check OpenVPN applies for ns-cert-type server: every usage restriction the
    /// certificate carries (extended key usage, Netscape cert type, key usage) must allow a TLS server;
    /// a certificate without such restrictions passes.
    /// </summary>
    private static bool IsUsableAsTlsServer(X509Certificate2 certificate)
    {
        string[] serverPurposes = ["1.3.6.1.5.5.7.3.1", "2.16.840.1.113730.4.1", "1.3.6.1.4.1.311.10.3.3"];
        foreach (var eku in certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>())
            if (!eku.EnhancedKeyUsages.Cast<Oid>().Any(o => serverPurposes.Contains(o.Value))) return false;

        var netscape = certificate.Extensions["2.16.840.1.113730.1.1"];
        if (netscape is not null)
        {
            try
            {
                byte[] bits = AsnDecoder.ReadBitString(netscape.RawData, AsnEncodingRules.DER, out _, out _);
                if (bits.Length == 0 || (bits[0] & 0x40) == 0) return false;
            }
            catch (AsnContentException)
            {
                return false;
            }
        }

        foreach (var usage in certificate.Extensions.OfType<X509KeyUsageExtension>())
        {
            const X509KeyUsageFlags tls = X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.KeyAgreement;
            if ((usage.KeyUsages & tls) == 0) return false;
        }
        return true;
    }

    private static bool MatchesName(X509Certificate2 certificate, string expected, string type)
    {
        string commonName = certificate.GetNameInfo(X509NameType.SimpleName, false);
        static string Normalize(string s) => string.Join(",", s.Split(',').Select(p => p.Trim()));
        return type switch
        {
            "name" => commonName == expected,
            "name-prefix" => commonName.StartsWith(expected, StringComparison.Ordinal),
            _ => Normalize(certificate.SubjectName.Decode(X500DistinguishedNameFlags.UseCommas | X500DistinguishedNameFlags.Reversed)) == Normalize(expected)
                 || Normalize(certificate.SubjectName.Decode(X500DistinguishedNameFlags.UseCommas)) == Normalize(expected),
        };
    }

    private int KeyBits => (_config.Cipher ?? "AES-256-GCM") switch
    {
        var c when c.StartsWith("AES-128", StringComparison.Ordinal) => 128,
        _ => 256,
    };

    /// <summary>
    /// The options consistency string, in the order OpenVPN itself writes it. Servers normally only
    /// compare it for warnings (or reject on mismatch with --opt-verify).
    /// </summary>
    private string OptionsString()
    {
        string cipher = _config.Cipher ?? "AES-256-GCM";
        bool aead = cipher.EndsWith("-GCM", StringComparison.Ordinal);
        int overhead = 1 + 4 + (aead ? 16 : 0) + (_config.Compression != CompressionFraming.None ? 1 : 0) + (_config.Fragment is not null ? 4 : 0) + 28;
        var parts = new List<string> { "V4", "dev-type tun", $"link-mtu {_config.TunMtu + overhead}", $"tun-mtu {_config.TunMtu}", "proto UDPv4" };
        if (_config.TlsAuthKey is not null && _config.KeyDirection is int direction) parts.Add($"keydir {direction}");
        parts.Add($"cipher {cipher}");
        parts.Add($"auth {(aead ? "[null-digest]" : _config.Auth)}");
        parts.Add($"keysize {KeyBits}");
        if (_config.TlsAuthKey is not null) parts.Add("tls-auth");
        parts.Add("key-method 2");
        parts.Add("tls-client");
        if (_config.Compression != CompressionFraming.None) parts.Add("comp-lzo");
        if (_config.Fragment is not null) parts.Add("mtu-dynamic");
        return string.Join(',', parts);
    }

    /// <summary>
    /// Capabilities sent to the server. IV_PROTO=2 announces P_DATA_V2 only; TLS keying-material export
    /// is deliberately not announced (SslStream cannot export it), so the keys come from the PRF.
    /// </summary>
    private static string PeerInfo()
    {
        var ciphers = string.Join(':', DataChannel.SupportedCiphers);
        return "IV_VER=2.6.12\nIV_PLAT=win\nIV_TCPNL=1\nIV_MTU=1600\nIV_NCP=2\n" +
               $"IV_CIPHERS={ciphers}\nIV_PROTO=2\nIV_LZO_STUB=1\nIV_COMP_STUB=1\nIV_COMP_STUBv2=1\n";
    }
}
