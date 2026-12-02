using System.Buffers.Binary;
using System.Security.Cryptography;

namespace MitmproxyGui.OpenVpn;

/// <summary>
/// AEAD data channel (AES-GCM). Packet: [op/key id][peer id (P_DATA_V2 only)][packet id][tag][ciphertext];
/// the nonce is packet id + 8 implicit bytes from the key material; the additional data is the opcode
/// header (P_DATA_V2 only) and the packet id.
/// </summary>
internal sealed class DataChannel : IDisposable
{
    public static readonly string[] SupportedCiphers = ["AES-256-GCM", "AES-128-GCM"];

    private readonly AesGcm _encrypt;
    private readonly AesGcm _decrypt;
    private readonly byte[] _encryptIv;
    private readonly byte[] _decryptIv;
    private readonly int _keyId;
    private readonly int? _peerId;
    private readonly ReplayWindow _replay = new();
    private readonly object _sendLock = new();
    private uint _sendId;

    public DataChannel(string cipher, byte[] keyMaterial, int keyId, int? peerId)
    {
        int keyLength = cipher switch
        {
            "AES-256-GCM" => 32,
            "AES-128-GCM" => 16,
            _ => throw new OpenVpnException($"data channel cipher '{cipher}' is not supported (supported: {string.Join(", ", SupportedCiphers)})"),
        };
        _encrypt = new AesGcm(keyMaterial.AsSpan(0, keyLength), 16);
        _encryptIv = keyMaterial.AsSpan(64, 8).ToArray();
        _decrypt = new AesGcm(keyMaterial.AsSpan(128, keyLength), 16);
        _decryptIv = keyMaterial.AsSpan(192, 8).ToArray();
        _keyId = keyId;
        _peerId = peerId;
        Cipher = cipher;
    }

    public string Cipher { get; }
    public long DroppedPackets;

    public byte[] Encrypt(ReadOnlySpan<byte> plaintext)
    {
        int header = _peerId is null ? 1 : 4;
        var packet = new byte[header + 4 + 16 + plaintext.Length];
        if (_peerId is int peerId)
        {
            packet[0] = Op.Header(Op.DataV2, _keyId);
            packet[1] = (byte)(peerId >> 16);
            packet[2] = (byte)(peerId >> 8);
            packet[3] = (byte)peerId;
        }
        else
        {
            packet[0] = Op.Header(Op.DataV1, _keyId);
        }
        Span<byte> nonce = stackalloc byte[12];
        lock (_sendLock)
        {
            uint id = ++_sendId;
            BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(header), id);
            BinaryPrimitives.WriteUInt32BigEndian(nonce, id);
            _encryptIv.CopyTo(nonce[4..]);
            var additional = _peerId is null ? packet.AsSpan(header, 4) : packet.AsSpan(0, header + 4);
            _encrypt.Encrypt(nonce, plaintext, packet.AsSpan(header + 20), packet.AsSpan(header + 4, 16), additional);
        }
        return packet;
    }

    /// <summary>Decrypts a received data packet; null if it is damaged, forged or replayed.</summary>
    public byte[]? Decrypt(ReadOnlySpan<byte> packet)
    {
        int header = Op.Opcode(packet[0]) == Op.DataV2 ? 4 : 1;
        if (packet.Length < header + 20 || Op.KeyId(packet[0]) != _keyId)
        {
            Interlocked.Increment(ref DroppedPackets);
            return null;
        }
        uint id = BinaryPrimitives.ReadUInt32BigEndian(packet[header..]);
        Span<byte> nonce = stackalloc byte[12];
        BinaryPrimitives.WriteUInt32BigEndian(nonce, id);
        _decryptIv.CopyTo(nonce[4..]);
        var additional = header == 4 ? packet[..(header + 4)] : packet.Slice(header, 4);
        var plaintext = new byte[packet.Length - header - 20];
        try
        {
            _decrypt.Decrypt(nonce, packet[(header + 20)..], packet.Slice(header + 4, 16), plaintext, additional);
        }
        catch (CryptographicException)
        {
            Interlocked.Increment(ref DroppedPackets);
            return null;
        }
        if (!_replay.Accept(id))
        {
            Interlocked.Increment(ref DroppedPackets);
            return null;
        }
        return plaintext;
    }

    public void Dispose()
    {
        _encrypt.Dispose();
        _decrypt.Dispose();
    }
}

/// <summary>
/// The layers between IP packets and the data channel: compression framing (no compression is
/// applied) and --fragment, which splits packets into numbered pieces with a 4-byte header.
/// </summary>
internal sealed class DataFraming(CompressionFraming compression, int? fragmentPayload)
{
    private const byte NoCompressByte = 0xFA;
    private const byte NoCompressByteSwap = 0xFB;
    private const byte StubV2Indicator = 0x50;

    private readonly Dictionary<int, Partial> _partials = [];
    private readonly object _sendLock = new();
    private byte _sendSequence;

    public CompressionFraming Compression { get; } = compression;
    public long UnsupportedPackets;

    /// <summary>Turns an IP packet into one or more data-channel plaintexts.</summary>
    public List<byte[]> Frame(ReadOnlySpan<byte> packet)
    {
        byte[] body = Compress(packet);
        if (fragmentPayload is not int max) return [body];
        if (body.Length <= max) return [Prepend(0, body)];

        int count = (body.Length + max - 1) / max;
        if (count > 32) throw new OpenVpnException("packet too large to fragment");
        byte sequence;
        lock (_sendLock) sequence = _sendSequence++;
        var pieces = new List<byte[]>(count);
        for (int i = 0; i < count; i++)
        {
            int offset = i * max;
            bool last = i == count - 1;
            uint header = (last ? 2u : 1u) | ((uint)sequence << 2) | ((uint)i << 10) | (last ? (uint)(max >> 2) << 15 : 0);
            pieces.Add(Prepend(header, body.AsSpan(offset, Math.Min(max, body.Length - offset))));
        }
        return pieces;
    }

    /// <summary>Turns a data-channel plaintext back into an IP packet; null while fragments are missing.</summary>
    public byte[]? Unframe(byte[] plaintext)
    {
        byte[]? body = fragmentPayload is null ? plaintext : Reassemble(plaintext);
        return body is null ? null : Decompress(body);
    }

    private byte[] Compress(ReadOnlySpan<byte> packet)
    {
        switch (Compression)
        {
            case CompressionFraming.LzoStub or CompressionFraming.LzoAdaptive:
                return [NoCompressByte, .. packet];
            case CompressionFraming.Stub when packet.Length > 0:
                return [NoCompressByteSwap, .. packet[1..], packet[0]];
            case CompressionFraming.StubV2 when packet.Length > 0 && packet[0] == StubV2Indicator:
                return [StubV2Indicator, 0, .. packet];
            default:
                return packet.ToArray();
        }
    }

    private byte[]? Decompress(byte[] body)
    {
        if (body.Length == 0) return null;
        switch (Compression)
        {
            case CompressionFraming.LzoStub or CompressionFraming.LzoAdaptive:
                if (body[0] == NoCompressByte) return body[1..];
                break;
            case CompressionFraming.Stub:
                if (body[0] == NoCompressByteSwap && body.Length > 1) return [body[^1], .. body.AsSpan(1, body.Length - 2)];
                break;
            case CompressionFraming.StubV2:
                if (body[0] != StubV2Indicator) return body;
                if (body.Length > 1 && body[1] == 0) return body[2..];
                break;
            default:
                return body;
        }
        Interlocked.Increment(ref UnsupportedPackets);
        return null;
    }

    private byte[]? Reassemble(byte[] plaintext)
    {
        if (plaintext.Length < 4) return null;
        uint header = BinaryPrimitives.ReadUInt32BigEndian(plaintext);
        int type = (int)(header & 3);
        if (type == 0) return plaintext[4..];
        if (type == 3) return null;

        int sequence = (int)((header >> 2) & 0xFF);
        int id = (int)((header >> 10) & 0x1F);
        if (!_partials.TryGetValue(sequence, out var partial))
        {
            long now = Environment.TickCount64;
            foreach (var stale in _partials.Where(p => now - p.Value.Started > 10_000).Select(p => p.Key).ToList())
                _partials.Remove(stale);
            _partials[sequence] = partial = new Partial();
        }
        partial.Pieces[id] = plaintext[4..];
        if (type == 2) partial.Last = id;
        if (partial.Last < 0) return null;
        for (int i = 0; i <= partial.Last; i++)
            if (partial.Pieces[i] is null) return null;
        _partials.Remove(sequence);
        return partial.Pieces.Take(partial.Last + 1).SelectMany(p => p!).ToArray();
    }

    private static byte[] Prepend(uint header, ReadOnlySpan<byte> body)
    {
        var result = new byte[4 + body.Length];
        BinaryPrimitives.WriteUInt32BigEndian(result, header);
        body.CopyTo(result.AsSpan(4));
        return result;
    }

    private sealed class Partial
    {
        public readonly byte[]?[] Pieces = new byte[]?[32];
        public int Last = -1;
        public readonly long Started = Environment.TickCount64;
    }
}
