using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace MitmproxyGui.OpenVpn;

/// <summary>The client's random material for key method 2.</summary>
internal sealed class KeySource
{
    public byte[] PreMaster { get; } = RandomNumberGenerator.GetBytes(48);
    public byte[] Random1 { get; } = RandomNumberGenerator.GetBytes(32);
    public byte[] Random2 { get; } = RandomNumberGenerator.GetBytes(32);
}

internal sealed record ServerKeyMessage(byte[] Random1, byte[] Random2, string Options);

/// <summary>
/// Key method 2: after the TLS handshake both peers exchange random material over the TLS tunnel and
/// derive the data-channel keys from it with the TLS 1.0 PRF.
/// </summary>
internal static class KeyExchange
{
    private const byte KeyMethod2 = 2;

    public static byte[] BuildClientMessage(KeySource source, string options, string? username, string? password, string peerInfo)
    {
        using var stream = new MemoryStream();
        Span<byte> u32 = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(u32, 0);
        stream.Write(u32);
        stream.WriteByte(KeyMethod2);
        stream.Write(source.PreMaster);
        stream.Write(source.Random1);
        stream.Write(source.Random2);
        WriteString(stream, options);
        if (username is not null)
        {
            WriteString(stream, username);
            WriteString(stream, password ?? "");
        }
        else
        {
            WriteEmpty(stream);
            WriteEmpty(stream);
        }
        WriteString(stream, peerInfo);
        return stream.ToArray();
    }

    public static ServerKeyMessage ParseServerMessage(ReadOnlySpan<byte> data)
    {
        if (data.Length < 4 + 1 + 64 + 2) throw new OpenVpnException("the server's key exchange message is too short");
        if (BinaryPrimitives.ReadUInt32BigEndian(data) != 0) throw new OpenVpnException("unexpected key exchange message from the server");
        if ((data[4] & 0x0F) != KeyMethod2) throw new OpenVpnException($"the server uses key method {data[4] & 0x0F}; only method 2 is supported");
        byte[] random1 = data.Slice(5, 32).ToArray();
        byte[] random2 = data.Slice(37, 32).ToArray();
        int length = BinaryPrimitives.ReadUInt16BigEndian(data[69..]);
        string options = length > 0 && data.Length >= 71 + length
            ? Encoding.ASCII.GetString(data.Slice(71, length - 1))
            : "";
        return new ServerKeyMessage(random1, random2, options);
    }

    /// <summary>
    /// Derives the 256 bytes of data-channel key material: two keys of 64 cipher + 64 HMAC bytes.
    /// The client encrypts with the first one and decrypts with the second.
    /// </summary>
    public static byte[] DeriveDataKeys(KeySource client, ServerKeyMessage server, ReadOnlySpan<byte> clientSessionId, ReadOnlySpan<byte> serverSessionId)
    {
        byte[] masterSeed = [.. "OpenVPN master secret"u8, .. client.Random1, .. server.Random1];
        byte[] master = Tls10Prf(client.PreMaster, masterSeed, 48);
        byte[] expansionSeed = [.. "OpenVPN key expansion"u8, .. client.Random2, .. server.Random2, .. clientSessionId, .. serverSessionId];
        return Tls10Prf(master, expansionSeed, 256);
    }

    /// <summary>The TLS 1.0 PRF: P_MD5(first half of secret) XOR P_SHA1(second half).</summary>
    public static byte[] Tls10Prf(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> seed, int length)
    {
        int half = (secret.Length + 1) / 2;
        var md5 = new byte[length];
        var sha1 = new byte[length];
        PHash(HashAlgorithmName.MD5, secret[..half], seed, md5);
        PHash(HashAlgorithmName.SHA1, secret[(secret.Length - half)..], seed, sha1);
        for (int i = 0; i < length; i++) md5[i] ^= sha1[i];
        return md5;
    }

    private static void PHash(HashAlgorithmName algorithm, ReadOnlySpan<byte> secret, ReadOnlySpan<byte> seed, Span<byte> output)
    {
        using var hmac = IncrementalHash.CreateHMAC(algorithm, secret);
        byte[] a = seed.ToArray();
        int position = 0;
        while (position < output.Length)
        {
            hmac.AppendData(a);
            a = hmac.GetHashAndReset();
            hmac.AppendData(a);
            hmac.AppendData(seed);
            byte[] block = hmac.GetHashAndReset();
            int n = Math.Min(block.Length, output.Length - position);
            block.AsSpan(0, n).CopyTo(output[position..]);
            position += n;
        }
    }

    private static void WriteString(Stream stream, string value)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(value);
        Span<byte> length = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(length, (ushort)(bytes.Length + 1));
        stream.Write(length);
        stream.Write(bytes);
        stream.WriteByte(0);
    }

    private static void WriteEmpty(Stream stream)
    {
        stream.WriteByte(0);
        stream.WriteByte(0);
    }
}
