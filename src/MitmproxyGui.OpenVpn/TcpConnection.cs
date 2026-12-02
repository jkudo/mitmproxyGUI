namespace MitmproxyGui.OpenVpn;

internal readonly record struct TcpHeader(
    ushort SourcePort, ushort DestinationPort, uint Seq, uint Ack, byte Flags, ushort Window, int? Mss, int? WindowScale)
{
    public const byte Fin = 0x01;
    public const byte Syn = 0x02;
    public const byte Rst = 0x04;
    public const byte Psh = 0x08;
    public const byte AckFlag = 0x10;

    public bool Has(byte flag) => (Flags & flag) != 0;
}

/// <summary>
/// One client-side TCP connection inside the tunnel: active open, retransmission (RFC 6298 timer,
/// fast retransmit, NewReno-style recovery), slow start / congestion avoidance, window scaling,
/// delayed ACKs, zero-window probes and orderly close in both directions.
/// </summary>
internal sealed class TcpConnection
{
    private enum State { SynSent, Established, FinWait1, FinWait2, CloseWait, Closing, LastAck, TimeWait, Closed }

    private const int SendCapacity = 512 * 1024;
    private const int ReceiveCapacity = 1024 * 1024;
    private const int OurWindowScale = 5;
    private const int InitialRtoMs = 1000;
    private const int MinRtoMs = 250;
    private const int MaxRtoMs = 30_000;
    private const int MaxRetransmits = 8;
    private const int DelayedAckMs = 40;
    private const int TimeWaitMs = 2000;
    private const int LingerMs = 30_000;

    private readonly VpnNetwork _network;
    private readonly object _lock = new();
    private readonly ByteQueue _send = new();
    private readonly ByteQueue _receive = new();
    private readonly Dictionary<uint, byte[]> _outOfOrder = [];
    private readonly TaskCompletionSource _connected = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly uint _iss = (uint)Random.Shared.NextInt64(0, uint.MaxValue);

    private State _state = State.SynSent;
    private int _mss;
    private bool _windowScaling;
    private int _peerWindowScale;

    // send side
    private uint _sndUna;
    private uint _sndNxt;
    private uint _sndWl1;
    private uint _sndWl2;
    private long _sndWnd;
    private bool _finQueued;
    private bool _finSent;
    private bool _finAcked;
    private uint _finSeq;
    private long _cwnd;
    private long _ssthresh = long.MaxValue;
    private int _dupAcks;
    private bool _inRecovery;
    private uint _recover;
    private int _rtoMs = InitialRtoMs;
    private long _rtoDeadline;
    private int _retransmits;
    private double _srtt = -1;
    private double _rttVar;
    private bool _timing;
    private uint _timedSeq;
    private long _timedAt;
    private long _persistDeadline;

    // receive side
    private uint _rcvNxt;
    private uint? _remoteFinSeq;
    private bool _remoteFin;
    private int _advertised;
    private int _unackedSegments;
    private long _ackDeadline;

    private bool _readClosed;
    private long _releasedAt;
    private long _timeWaitUntil;
    private Exception? _error;
    private TaskCompletionSource? _readWaiter;
    private TaskCompletionSource? _writeWaiter;

    public TcpConnection(VpnNetwork network, ushort localPort, uint remoteAddress, ushort remotePort, int mss)
    {
        _network = network;
        LocalPort = localPort;
        RemoteAddress = remoteAddress;
        RemotePort = remotePort;
        _mss = mss;
    }

    public ushort LocalPort { get; }
    public uint RemoteAddress { get; }
    public ushort RemotePort { get; }

    public bool IsClosed
    {
        get { lock (_lock) return _state == State.Closed; }
    }

    private static long Now => Environment.TickCount64;
    private static bool Before(uint a, uint b) => (int)(a - b) < 0;
    private static bool After(uint a, uint b) => (int)(a - b) > 0;

    // ------------------------------------------------------------ application side

    public async Task ConnectAsync(CancellationToken token)
    {
        lock (_lock)
        {
            _sndUna = _iss;
            _sndNxt = _iss + 1;
            SendSyn();
            _timing = true;
            _timedSeq = _iss;
            _timedAt = Now;
            _rtoDeadline = Now + _rtoMs;
        }
        using (token.Register(() => Abort(new OperationCanceledException(token))))
            await _connected.Task;
    }

    public async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token)
    {
        while (true)
        {
            Task wait;
            lock (_lock)
            {
                if (_receive.Count > 0)
                {
                    int n = _receive.Read(buffer.Span);
                    MaybeSendWindowUpdate();
                    return n;
                }
                if (_remoteFin) return 0;
                if (_error is not null) throw new IOException(_error.Message, _error);
                if (_state == State.Closed) return 0;
                _readWaiter ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                wait = _readWaiter.Task;
            }
            await wait.WaitAsync(token);
        }
    }

    public async ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken token)
    {
        while (!data.IsEmpty)
        {
            Task wait;
            lock (_lock)
            {
                if (_error is not null) throw new IOException(_error.Message, _error);
                if (_finQueued || _state is not (State.Established or State.CloseWait)) throw new IOException("the connection is closed");
                int room = SendCapacity - _send.Count;
                if (room > 0)
                {
                    int n = Math.Min(room, data.Length);
                    _send.Write(data.Span[..n]);
                    data = data[n..];
                    TrySend(Now);
                    continue;
                }
                _writeWaiter ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                wait = _writeWaiter.Task;
            }
            await wait.WaitAsync(token);
        }
    }

    /// <summary>Sends FIN after the queued data (half-close); reading continues.</summary>
    public void ShutdownWrite()
    {
        lock (_lock)
        {
            if (_finQueued || _state is not (State.Established or State.CloseWait)) return;
            _finQueued = true;
            TrySend(Now);
        }
    }

    /// <summary>The application is done: close gracefully, discard further data, reset if it lingers.</summary>
    public void Release()
    {
        lock (_lock)
        {
            if (_state == State.Closed) return;
            if (_state == State.SynSent)
            {
                Fail(new IOException("connection closed"));
                return;
            }
            _readClosed = true;
            _receive.Discard(_receive.Count);
            if (_releasedAt == 0) _releasedAt = Now;
            if (!_finQueued && _state is State.Established or State.CloseWait)
            {
                _finQueued = true;
                TrySend(Now);
            }
        }
    }

    /// <summary>Resets the connection.</summary>
    public void Abort(Exception error)
    {
        lock (_lock)
        {
            if (_state == State.Closed) return;
            if (_state != State.SynSent)
                _network.SendTcp(LocalPort, RemoteAddress, RemotePort, _sndNxt, _rcvNxt, TcpHeader.Rst | TcpHeader.AckFlag, 0, default, default);
            Fail(error);
        }
    }

    /// <summary>The tunnel went away: fail without sending anything.</summary>
    public void Drop(Exception error)
    {
        lock (_lock)
        {
            if (_state != State.Closed) Fail(error);
        }
    }

    // ------------------------------------------------------------ network side

    public void OnSegment(in TcpHeader h, ReadOnlySpan<byte> data)
    {
        lock (_lock)
        {
            if (_state == State.Closed) return;
            long now = Now;

            if (h.Has(TcpHeader.Rst))
            {
                if (_state == State.SynSent)
                {
                    if (h.Has(TcpHeader.AckFlag) && h.Ack == _iss + 1) Fail(new IOException("connection refused"));
                }
                else if (!Before(h.Seq, _rcvNxt) && Before(h.Seq, _rcvNxt + (uint)Math.Max(_advertised, 1)))
                {
                    Fail(new IOException("connection reset by the server"));
                }
                return;
            }

            if (_state == State.SynSent)
            {
                HandleSynAck(h, now);
                return;
            }
            if (h.Has(TcpHeader.Syn))
            {
                SendAck(); // our ACK of the SYN-ACK was lost
                return;
            }

            if (h.Has(TcpHeader.AckFlag)) ProcessAck(h, data.Length, now);
            if (_state == State.Closed) return;

            bool ackNow = false;
            if (data.Length > 0) ackNow = ProcessData(h.Seq, data);
            if (h.Has(TcpHeader.Fin))
            {
                _remoteFinSeq = h.Seq + (uint)data.Length;
                ackNow = true;
            }
            CheckRemoteFin(now);
            if (ackNow) SendAck();
            else if (data.Length > 0 && _ackDeadline == 0) _ackDeadline = now + DelayedAckMs;
            TrySend(now);
        }
    }

    public void OnTimer(long now)
    {
        lock (_lock)
        {
            if (_state == State.Closed) return;
            if (_state == State.TimeWait)
            {
                if (now >= _timeWaitUntil) Close();
                return;
            }
            if (_releasedAt != 0 && now - _releasedAt > LingerMs)
            {
                _network.SendTcp(LocalPort, RemoteAddress, RemotePort, _sndNxt, _rcvNxt, TcpHeader.Rst | TcpHeader.AckFlag, 0, default, default);
                Fail(new IOException("the connection did not close in time"));
                return;
            }
            if (_ackDeadline != 0 && now >= _ackDeadline) SendAck();

            if (_rtoDeadline != 0 && now >= _rtoDeadline)
            {
                // A peer that advertises a zero window is alive but not reading: the 1-byte probes
                // sent meanwhile are not counted towards the retransmission limit.
                bool probing = _sndWnd == 0 && _state != State.SynSent;
                if (probing) _retransmits = 0;
                else if (++_retransmits > MaxRetransmits)
                {
                    Fail(new IOException("connection timed out"));
                    return;
                }
                _rtoMs = Math.Min(_rtoMs * 2, MaxRtoMs);
                if (_state == State.SynSent)
                {
                    SendSyn();
                    _timing = false;
                    _rtoDeadline = now + _rtoMs;
                }
                else if (_sndNxt == _sndUna)
                {
                    _rtoDeadline = 0;
                }
                else
                {
                    _ssthresh = Math.Max((long)(uint)(_sndNxt - _sndUna) / 2, 2L * _mss);
                    _cwnd = _mss;
                    _inRecovery = true;
                    _recover = _sndNxt;
                    _dupAcks = 0;
                    RetransmitFirst(now);
                }
            }

            if (_persistDeadline != 0 && now >= _persistDeadline)
            {
                _persistDeadline = 0;
                if (_sndWnd == 0 && _sndNxt == _sndUna && _send.Count > 0 && _state is State.Established or State.CloseWait)
                {
                    SendData(_sndNxt, 0, 1, push: true); // zero-window probe
                    _sndNxt += 1;
                    _rtoDeadline = now + _rtoMs;
                }
            }
        }
    }

    private void HandleSynAck(in TcpHeader h, long now)
    {
        if (!h.Has(TcpHeader.Syn) || !h.Has(TcpHeader.AckFlag) || h.Ack != _iss + 1) return;
        _rcvNxt = h.Seq + 1;
        _sndUna = h.Ack;
        _sndWl1 = h.Seq;
        _sndWl2 = h.Ack;
        _mss = Math.Min(_mss, h.Mss ?? 536);
        if (h.WindowScale is int scale)
        {
            _windowScaling = true;
            _peerWindowScale = Math.Min(scale, 14);
        }
        _sndWnd = h.Window; // the window of a SYN is never scaled
        _cwnd = 10L * _mss;
        if (_timing) SampleRtt(now - _timedAt);
        else _rtoMs = InitialRtoMs;
        _timing = false;
        _retransmits = 0;
        _rtoDeadline = 0;
        _state = State.Established;
        SendAck();
        _connected.TrySetResult();
        TrySend(now);
    }

    private void ProcessAck(in TcpHeader h, int dataLength, long now)
    {
        uint ack = h.Ack;
        long window = (long)h.Window << (_windowScaling ? _peerWindowScale : 0);
        if (After(ack, _sndNxt))
        {
            SendAck();
            return;
        }
        if (After(ack, _sndUna))
        {
            int acked = (int)(ack - _sndUna);
            int dataAcked = Math.Min(acked, _send.Count);
            _send.Discard(dataAcked);
            _sndUna = ack;
            _retransmits = 0;
            if (_timing && After(ack, _timedSeq))
            {
                SampleRtt(now - _timedAt);
                _timing = false;
            }
            if (_inRecovery)
            {
                if (!Before(ack, _recover))
                {
                    _inRecovery = false;
                    _cwnd = Math.Max(_ssthresh, _mss);
                }
                else
                {
                    RetransmitFirst(now); // partial ACK: the next hole is lost too
                    _cwnd = Math.Max(_cwnd - dataAcked + _mss, _mss);
                }
            }
            else if (_cwnd < _ssthresh)
            {
                _cwnd += Math.Min(dataAcked, _mss);
            }
            else
            {
                _cwnd += Math.Max(1, (long)_mss * _mss / _cwnd);
            }
            _dupAcks = 0;
            _rtoDeadline = _sndUna == _sndNxt ? 0 : now + _rtoMs;
            if (_finSent && !_finAcked && !Before(ack, _finSeq + 1)) OnFinAcked(now);
            WakeWriter();
        }
        else if (ack == _sndUna && dataLength == 0 && !h.Has(TcpHeader.Fin) && _sndNxt != _sndUna && window == _sndWnd)
        {
            _dupAcks++;
            if (_dupAcks == 3 && !_inRecovery)
            {
                _ssthresh = Math.Max((long)(uint)(_sndNxt - _sndUna) / 2, 2L * _mss);
                _cwnd = _ssthresh + 3L * _mss;
                _inRecovery = true;
                _recover = _sndNxt;
                RetransmitFirst(now);
            }
            else if (_dupAcks > 3 && _inRecovery)
            {
                _cwnd += _mss;
            }
        }

        if (Before(_sndWl1, h.Seq) || (_sndWl1 == h.Seq && !Before(ack, _sndWl2)))
        {
            _sndWnd = window;
            _sndWl1 = h.Seq;
            _sndWl2 = ack;
            if (window > 0) _persistDeadline = 0;
        }
    }

    private void OnFinAcked(long now)
    {
        _finAcked = true;
        switch (_state)
        {
            case State.FinWait1:
                _state = State.FinWait2;
                break;
            case State.Closing:
                EnterTimeWait(now);
                break;
            case State.LastAck:
                Close();
                break;
        }
    }

    /// <summary>Returns true when the segment should be acknowledged right away.</summary>
    private bool ProcessData(uint seq, ReadOnlySpan<byte> data)
    {
        if (_remoteFin) return true;
        uint end = seq + (uint)data.Length;
        if (!After(end, _rcvNxt)) return true; // duplicate
        if (Before(seq, _rcvNxt))
        {
            data = data[(int)(_rcvNxt - seq)..];
            seq = _rcvNxt;
        }
        if (seq != _rcvNxt)
        {
            if (_outOfOrder.Count < 1024 && seq - _rcvNxt < ReceiveCapacity) _outOfOrder.TryAdd(seq, data.ToArray());
            return true;
        }
        Accept(data);
        DrainOutOfOrder();
        return ++_unackedSegments >= 2 || _outOfOrder.Count > 0;
    }

    private void Accept(ReadOnlySpan<byte> data)
    {
        int room = Math.Max(0, ReceiveCapacity - _receive.Count);
        int n = Math.Min(room, data.Length);
        if (!_readClosed) _receive.Write(data[..n]);
        _rcvNxt += (uint)n;
        WakeReader();
    }

    private void DrainOutOfOrder()
    {
        bool progress = true;
        while (progress && _outOfOrder.Count > 0)
        {
            progress = false;
            foreach (var (seq, segment) in _outOfOrder)
            {
                uint end = seq + (uint)segment.Length;
                if (!After(end, _rcvNxt))
                {
                    _outOfOrder.Remove(seq);
                    progress = true;
                    break;
                }
                if (!After(seq, _rcvNxt))
                {
                    _outOfOrder.Remove(seq);
                    Accept(segment.AsSpan((int)(_rcvNxt - seq)));
                    progress = true;
                    break;
                }
            }
        }
    }

    private void CheckRemoteFin(long now)
    {
        if (_remoteFin || _remoteFinSeq is not uint fin || fin != _rcvNxt) return;
        _remoteFin = true;
        _rcvNxt++;
        WakeReader();
        switch (_state)
        {
            case State.Established:
                _state = State.CloseWait;
                break;
            case State.FinWait1:
                _state = State.Closing;
                break;
            case State.FinWait2:
                EnterTimeWait(now);
                break;
        }
    }

    private void TrySend(long now)
    {
        if (_state is not (State.Established or State.CloseWait)) return;
        long window = Math.Min(_sndWnd, _cwnd);
        while (true)
        {
            int offset = (int)(_sndNxt - _sndUna);
            int unsent = _send.Count - offset;
            if (unsent <= 0) break;
            long room = window - offset;
            if (room <= 0)
            {
                if (_sndWnd == 0 && offset == 0 && _persistDeadline == 0) _persistDeadline = now + _rtoMs;
                break;
            }
            int length = (int)Math.Min(Math.Min(unsent, _mss), room);
            if (length < _mss && length < unsent && offset > 0) break; // wait for a full segment
            SendData(_sndNxt, offset, length, push: length == unsent);
            if (!_timing)
            {
                _timing = true;
                _timedSeq = _sndNxt;
                _timedAt = now;
            }
            _sndNxt += (uint)length;
            if (_rtoDeadline == 0) _rtoDeadline = now + _rtoMs;
        }

        if (_finQueued && !_finSent && (int)(_sndNxt - _sndUna) == _send.Count)
        {
            _finSeq = _sndNxt;
            Send(_sndNxt, TcpHeader.Fin, default);
            _sndNxt++;
            _finSent = true;
            _state = _state == State.Established ? State.FinWait1 : State.LastAck;
            if (_rtoDeadline == 0) _rtoDeadline = now + _rtoMs;
        }
    }

    private void RetransmitFirst(long now)
    {
        _timing = false; // Karn: no RTT samples from retransmissions
        int inFlight = (int)(_sndNxt - _sndUna);
        int length = Math.Min(Math.Min(_send.Count, _mss), inFlight);
        if (length > 0) SendData(_sndUna, 0, length, push: false);
        else if (_finSent && !_finAcked) Send(_finSeq, TcpHeader.Fin, default);
        _rtoDeadline = now + _rtoMs;
    }

    private void SampleRtt(long rttMs)
    {
        double r = Math.Max(1, rttMs);
        if (_srtt < 0)
        {
            _srtt = r;
            _rttVar = r / 2;
        }
        else
        {
            _rttVar = 0.75 * _rttVar + 0.25 * Math.Abs(_srtt - r);
            _srtt = 0.875 * _srtt + 0.125 * r;
        }
        _rtoMs = (int)Math.Clamp(_srtt + Math.Max(10, 4 * _rttVar), MinRtoMs, MaxRtoMs);
    }

    private void MaybeSendWindowUpdate()
    {
        if (_state is not (State.Established or State.FinWait1 or State.FinWait2)) return;
        int free = ReceiveCapacity - _receive.Count;
        if (free - _advertised >= Math.Max(2 * _mss, ReceiveCapacity / 4)) SendAck();
    }

    private void EnterTimeWait(long now)
    {
        _state = State.TimeWait;
        _timeWaitUntil = now + TimeWaitMs;
        _rtoDeadline = 0;
        _persistDeadline = 0;
    }

    private void Fail(Exception error)
    {
        _error ??= error;
        _connected.TrySetException(error);
        Close();
    }

    private void Close()
    {
        _state = State.Closed;
        _rtoDeadline = _ackDeadline = _persistDeadline = 0;
        _outOfOrder.Clear();
        WakeReader();
        WakeWriter();
    }

    private void WakeReader()
    {
        var waiter = _readWaiter;
        _readWaiter = null;
        waiter?.TrySetResult();
    }

    private void WakeWriter()
    {
        var waiter = _writeWaiter;
        _writeWaiter = null;
        waiter?.TrySetResult();
    }

    // ------------------------------------------------------------ segment output (caller holds _lock)

    private void SendSyn()
    {
        Span<byte> options = [2, 4, (byte)(_mss >> 8), (byte)_mss, 1, 3, 3, OurWindowScale];
        _network.SendTcp(LocalPort, RemoteAddress, RemotePort, _iss, 0, TcpHeader.Syn, (ushort)Math.Min(ReceiveCapacity, 65535), options, default);
    }

    private void SendData(uint seq, int offset, int length, bool push)
    {
        var data = new byte[length];
        _send.Peek(offset, data);
        Send(seq, push ? TcpHeader.Psh : (byte)0, data);
    }

    private void SendAck() => Send(_sndNxt, 0, default);

    private void Send(uint seq, byte flags, ReadOnlySpan<byte> data)
    {
        _network.SendTcp(LocalPort, RemoteAddress, RemotePort, seq, _rcvNxt, (byte)(flags | TcpHeader.AckFlag), WindowField(), default, data);
        _unackedSegments = 0;
        _ackDeadline = 0;
    }

    private ushort WindowField()
    {
        int free = Math.Max(0, ReceiveCapacity - _receive.Count);
        int scale = _windowScaling ? OurWindowScale : 0;
        int field = Math.Min(free >> scale, 65535);
        _advertised = field << scale;
        return (ushort)field;
    }
}

/// <summary>Stream view of a tunnel TCP connection.</summary>
internal sealed class TcpStream(TcpConnection connection) : Stream
{
    public override bool CanRead => true;
    public override bool CanWrite => true;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    public override int Read(byte[] buffer, int offset, int count) =>
        connection.ReadAsync(buffer.AsMemory(offset, count), default).AsTask().GetAwaiter().GetResult();

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        connection.ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        connection.ReadAsync(buffer, cancellationToken);

    public override void Write(byte[] buffer, int offset, int count) =>
        connection.WriteAsync(buffer.AsMemory(offset, count), default).AsTask().GetAwaiter().GetResult();

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        connection.WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
        connection.WriteAsync(buffer, cancellationToken);

    public void ShutdownWrite() => connection.ShutdownWrite();

    public void Abort() => connection.Abort(new IOException("connection aborted"));

    protected override void Dispose(bool disposing)
    {
        if (disposing) connection.Release();
        base.Dispose(disposing);
    }
}
