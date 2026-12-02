using System.Buffers.Binary;
using System.Security.Cryptography;

namespace MitmproxyGui.OpenVpn;

public class OpenVpnException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>The server rejected the credentials; retrying with the same ones is pointless.</summary>
public sealed class OpenVpnAuthenticationException(string message) : OpenVpnException(message);

/// <summary>Packet opcodes of the OpenVPN wire protocol (high 5 bits of the first byte).</summary>
internal static class Op
{
    public const byte ControlSoftResetV1 = 3;
    public const byte ControlV1 = 4;
    public const byte AckV1 = 5;
    public const byte DataV1 = 6;
    public const byte ControlHardResetClientV2 = 7;
    public const byte ControlHardResetServerV2 = 8;
    public const byte DataV2 = 9;

    public static byte Header(byte opcode, int keyId) => (byte)((opcode << 3) | (keyId & 7));
    public static byte Opcode(byte header) => (byte)(header >> 3);
    public static int KeyId(byte header) => header & 7;
    public static bool IsData(byte opcode) => opcode is DataV1 or DataV2;
}

/// <summary>Fixed payloads that travel on the data channel instead of IP packets.</summary>
internal static class Magic
{
    /// <summary>Keepalive ping (--ping).</summary>
    public static ReadOnlySpan<byte> Ping =>
        [0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48];

    /// <summary>Prefix of options-consistency-check (OCC) messages.</summary>
    public static ReadOnlySpan<byte> Occ =>
        [0x28, 0x7f, 0x34, 0x6b, 0xd4, 0xef, 0x7a, 0x81, 0x2d, 0x56, 0xb8, 0xd3, 0xaf, 0xc5, 0x45, 0x9c];

    public const byte OccExit = 6;
}

/// <summary>Sliding-window replay protection for 32-bit packet ids.</summary>
internal sealed class ReplayWindow
{
    private uint _highest;
    private ulong _seen;
    private uint _epoch;

    /// <summary>Accepts each id once; ids more than 64 behind the newest one are rejected.</summary>
    public bool Accept(uint id, uint epoch = 0)
    {
        if (epoch != _epoch)
        {
            if (epoch < _epoch) return false;
            _epoch = epoch;
            _highest = 0;
            _seen = 0;
        }
        if (id > _highest)
        {
            uint shift = id - _highest;
            _seen = shift >= 64 ? 0 : _seen << (int)shift;
            _seen |= 1;
            _highest = id;
            return true;
        }
        uint behind = _highest - id;
        if (behind >= 64) return false;
        ulong bit = 1UL << (int)behind;
        if ((_seen & bit) != 0) return false;
        _seen |= bit;
        return true;
    }
}

/// <summary>Adds and checks the authentication of control-channel packets.</summary>
internal interface IControlWrap
{
    /// <summary>Builds a control packet: opcode/key id, local session id and the body.</summary>
    byte[] Wrap(byte header, ReadOnlySpan<byte> sessionId, ReadOnlySpan<byte> body);

    /// <summary>Verifies a received control packet; returns the offset of its body or -1.</summary>
    int Unwrap(ReadOnlySpan<byte> packet);
}

/// <summary>Control packets without --tls-auth: [op][session id][body].</summary>
internal sealed class PlainControlWrap : IControlWrap
{
    public byte[] Wrap(byte header, ReadOnlySpan<byte> sessionId, ReadOnlySpan<byte> body)
    {
        var packet = new byte[9 + body.Length];
        packet[0] = header;
        sessionId.CopyTo(packet.AsSpan(1, 8));
        body.CopyTo(packet.AsSpan(9));
        return packet;
    }

    public int Unwrap(ReadOnlySpan<byte> packet) => packet.Length >= 9 ? 9 : -1;
}

/// <summary>
/// --tls-auth: every control packet carries an HMAC made with a pre-shared static key.
/// Wire format: [op][session id][hmac][packet id][time][body]; the HMAC covers
/// [packet id][time][op][session id][body].
/// </summary>
internal sealed class TlsAuthWrap : IControlWrap
{
    private readonly HashAlgorithmName _algorithm;
    private readonly int _hmacSize;
    private readonly byte[] _sendKey;
    private readonly byte[] _receiveKey;
    private readonly uint _time = (uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    private readonly ReplayWindow _replay = new();
    private uint _sendId;

    /// <param name="staticKey">The 2048-bit static key (four 512-bit slots: cipher0, hmac0, cipher1, hmac1).</param>
    /// <param name="direction">key-direction: 0, 1, or null for bidirectional use.</param>
    /// <param name="digest">The --auth digest, e.g. SHA512.</param>
    public TlsAuthWrap(byte[] staticKey, int? direction, string digest)
    {
        if (staticKey.Length != 256) throw new OpenVpnException("the tls-auth key must be 2048 bits");
        (_algorithm, _hmacSize) = Digest(digest);
        int sendSlot = direction == 1 ? 1 : 0;
        int receiveSlot = direction switch { 0 => 1, 1 => 0, _ => 0 };
        _sendKey = staticKey.AsSpan(sendSlot * 128 + 64, _hmacSize).ToArray();
        _receiveKey = staticKey.AsSpan(receiveSlot * 128 + 64, _hmacSize).ToArray();
    }

    public static (HashAlgorithmName, int) Digest(string name) => name.ToUpperInvariant() switch
    {
        "SHA1" => (HashAlgorithmName.SHA1, 20),
        "SHA256" => (HashAlgorithmName.SHA256, 32),
        "SHA384" => (HashAlgorithmName.SHA384, 48),
        "SHA512" => (HashAlgorithmName.SHA512, 64),
        "MD5" => (HashAlgorithmName.MD5, 16),
        _ => throw new OpenVpnException($"unsupported --auth digest '{name}'"),
    };

    public byte[] Wrap(byte header, ReadOnlySpan<byte> sessionId, ReadOnlySpan<byte> body)
    {
        int idOffset = 9 + _hmacSize;
        var packet = new byte[idOffset + 8 + body.Length];
        packet[0] = header;
        sessionId.CopyTo(packet.AsSpan(1, 8));
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(idOffset), ++_sendId);
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(idOffset + 4), _time);
        body.CopyTo(packet.AsSpan(idOffset + 8));
        ComputeHmac(_sendKey, packet, packet.AsSpan(9, _hmacSize));
        return packet;
    }

    public int Unwrap(ReadOnlySpan<byte> packet)
    {
        int idOffset = 9 + _hmacSize;
        if (packet.Length < idOffset + 8) return -1;
        Span<byte> mac = stackalloc byte[_hmacSize];
        ComputeHmac(_receiveKey, packet, mac);
        if (!CryptographicOperations.FixedTimeEquals(mac, packet.Slice(9, _hmacSize))) return -1;
        uint id = BinaryPrimitives.ReadUInt32BigEndian(packet[idOffset..]);
        uint time = BinaryPrimitives.ReadUInt32BigEndian(packet[(idOffset + 4)..]);
        return _replay.Accept(id, time) ? idOffset + 8 : -1;
    }

    private void ComputeHmac(byte[] key, ReadOnlySpan<byte> packet, Span<byte> destination)
    {
        int idOffset = 9 + _hmacSize;
        using var hmac = IncrementalHash.CreateHMAC(_algorithm, key);
        hmac.AppendData(packet.Slice(idOffset, 8));
        hmac.AppendData(packet[..9]);
        hmac.AppendData(packet[(idOffset + 8)..]);
        hmac.GetHashAndReset(destination);
    }
}
