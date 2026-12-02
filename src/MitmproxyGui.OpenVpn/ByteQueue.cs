namespace MitmproxyGui.OpenVpn;

/// <summary>A growable ring buffer of bytes (not thread-safe).</summary>
internal sealed class ByteQueue
{
    private byte[] _buffer = new byte[16 * 1024];
    private int _head;

    public int Count { get; private set; }

    public void Write(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return;
        EnsureCapacity(Count + data.Length);
        int tail = (_head + Count) % _buffer.Length;
        int first = Math.Min(data.Length, _buffer.Length - tail);
        data[..first].CopyTo(_buffer.AsSpan(tail));
        data[first..].CopyTo(_buffer);
        Count += data.Length;
    }

    /// <summary>Copies bytes starting <paramref name="offset"/> bytes after the head without removing them.</summary>
    public void Peek(int offset, Span<byte> destination)
    {
        int start = (_head + offset) % _buffer.Length;
        int first = Math.Min(destination.Length, _buffer.Length - start);
        _buffer.AsSpan(start, first).CopyTo(destination);
        _buffer.AsSpan(0, destination.Length - first).CopyTo(destination[first..]);
    }

    public int Read(Span<byte> destination)
    {
        int n = Math.Min(destination.Length, Count);
        Peek(0, destination[..n]);
        Discard(n);
        return n;
    }

    public void Discard(int count)
    {
        _head = (_head + count) % _buffer.Length;
        Count -= count;
        if (Count == 0) _head = 0;
    }

    private void EnsureCapacity(int needed)
    {
        if (needed <= _buffer.Length) return;
        int size = _buffer.Length;
        while (size < needed) size *= 2;
        var bigger = new byte[size];
        Peek(0, bigger.AsSpan(0, Count));
        _buffer = bigger;
        _head = 0;
    }
}
