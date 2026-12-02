// Connects to an OpenVPN server with the user-space client and checks the tunnel with a DNS query
// and ICMP pings. Never prints credentials, keys or certificates.
//
//   dotnet run --project tools/OpenVpnProbe -- <config.ovpn> <auth file: user line, password line> [ping target]

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using MitmproxyGui.OpenVpn;

if (args.Length < 2)
{
    Console.WriteLine("usage: OpenVpnProbe <config.ovpn> <auth file> [ping target]");
    return 2;
}

var config = OvpnConfig.Parse(File.ReadAllText(args[0]));
if (config.UnknownDirectives.Count > 0) Console.WriteLine("ignored directives: " + string.Join(" ", config.UnknownDirectives));
var (username, password) = ReadCredentials(args[1]);

if (args.Length > 2 && args[2] == "--proxy")
{
    // Tunnel + local HTTP proxy, exercised with curl.
    var clock = Stopwatch.StartNew();
    await using var tunnel = new VpnTunnel(config, username, password, m => Console.WriteLine($"  [{clock.Elapsed.TotalSeconds,5:F1}s] {m}"));
    try
    {
        await tunnel.StartAsync();
    }
    catch (Exception ex)
    {
        Console.WriteLine("[FAIL] tunnel: " + ex.Message);
        return 1;
    }
    Console.WriteLine($"[OK] tunnel {tunnel.Detail}; proxy on 127.0.0.1:{tunnel.ProxyPort}");
    string proxy = $"http://127.0.0.1:{tunnel.ProxyPort}";
    string upload = Path.Combine(Path.GetTempPath(), "ovpn-probe-upload.bin");
    File.WriteAllBytes(upload, RandomBytes(2_000_000));
    (string Name, string Args)[] tests =
    [
        ("egress (https)", $"-s -x {proxy} https://www.cloudflare.com/cdn-cgi/trace"),
        ("plain http", $"-s -o NUL -w \"status=%{{http_code}} bytes=%{{size_download}}\" -x {proxy} http://example.com/"),
        ("download 10 MB", $"-s -o NUL -w \"status=%{{http_code}} bytes=%{{size_download}} speed=%{{speed_download}}B/s\" -x {proxy} \"https://speed.cloudflare.com/__down?bytes=10000000\""),
        ("upload 2 MB", $"-s -o NUL -w \"status=%{{http_code}} sent=%{{size_upload}} speed=%{{speed_upload}}B/s\" -x {proxy} --data-binary @\"{upload}\" https://speed.cloudflare.com/__up"),
        ("parallel x8", $"-s -o NUL -o NUL -o NUL -o NUL -o NUL -o NUL -o NUL -o NUL -w \"%{{http_code}} \" -Z -x {proxy} https://example.com/ https://example.org/ https://www.cloudflare.com/ https://httpbin.org/get https://example.com/a https://example.org/b https://www.wikipedia.org/ https://www.google.com/"),
    ];
    bool ok = true;
    foreach (var (name, curlArgs) in tests)
    {
        var sw = Stopwatch.StartNew();
        var (code, output) = await RunCurl(curlArgs);
        if (name.StartsWith("egress")) output = string.Join(" ", output.Split('\n').Where(l => l.StartsWith("ip=") || l.StartsWith("loc=") || l.StartsWith("colo=")));
        Console.WriteLine($"[{(code == 0 ? "OK" : "FAIL")}] {name}: {output.Trim()} ({sw.Elapsed.TotalSeconds:F1}s)");
        ok &= code == 0;
    }
    File.Delete(upload);
    return ok ? 0 : 1;
}

var received = new BlockingCollection<byte[]>();
var stopwatch = Stopwatch.StartNew();
await using var client = new OpenVpnClient(config, username, password, message => Console.WriteLine($"  [{stopwatch.Elapsed.TotalSeconds,5:F1}s] {message}"));
client.PacketReceived += packet => received.Add(packet);

PushReply push;
try
{
    push = await client.ConnectAsync();
}
catch (Exception ex)
{
    Console.WriteLine("[FAIL] connect: " + ex.Message);
    return 1;
}
Console.WriteLine($"[OK] connected in {stopwatch.Elapsed.TotalSeconds:F1}s");
Console.WriteLine($"     TLS: {client.TlsDescription}; data channel: {client.DataCipher}; peer-id: {push.PeerId?.ToString() ?? "-"}");
Console.WriteLine($"     pushed: {push}");

var local = push.LocalAddress ?? throw new InvalidOperationException("no ifconfig pushed");
bool allOk = true;

// --- DNS query through the tunnel
var dns = push.DnsServers.FirstOrDefault(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) ?? push.RouteGateway;
if (dns is not null)
{
    ushort queryId = (ushort)Random.Shared.Next(1, 65535);
    client.SendPacket(Packets.Udp(local, dns, 40000, 53, Packets.DnsQuery(queryId, "example.com")));
    var reply = Wait(received, 5000, p => Packets.IsUdpFrom(p, dns, 53) && Packets.ParseDnsAnswer(Packets.UdpPayload(p), queryId) is not null);
    var answer = reply is null ? null : Packets.ParseDnsAnswer(Packets.UdpPayload(reply), queryId);
    if (answer is { Count: > 0 }) Console.WriteLine($"[OK] DNS via {dns}: example.com -> {string.Join(", ", answer)}");
    else { Console.WriteLine($"[FAIL] no DNS answer from {dns}"); allOk = false; }
}

// --- ICMP echo through the tunnel
var target = args.Length > 2 ? IPAddress.Parse(args[2]) : IPAddress.Parse("1.1.1.1");
int replies = 0;
for (ushort seq = 1; seq <= 3; seq++)
{
    var sent = Stopwatch.StartNew();
    client.SendPacket(Packets.Ipv4(local, target, 1, Packets.IcmpEcho(0x4d47, seq)));
    var echo = Wait(received, 3000, p => Packets.IsEchoReply(p, target, 0x4d47, seq));
    if (echo is not null) { replies++; Console.WriteLine($"[OK] ping {target} seq={seq} {sent.ElapsedMilliseconds} ms"); }
    else Console.WriteLine($"[--] ping {target} seq={seq} timed out");
}
if (replies == 0) allOk = false;
Console.WriteLine($"dropped data packets: {client.DroppedDataPackets}");
return allOk ? 0 : 1;

// Reads an auth-user-pass file: either the OpenVPN format (user name line, password line) or
// labelled lines such as "user:..." / "password=...".
static (string? Username, string? Password) ReadCredentials(string path)
{
    var label = new Regex(@"^\s*(?<key>user(name)?|login|pass(word)?)\s*[:=]\s*(?<value>.*?)\s*$", RegexOptions.IgnoreCase);
    string? username = null, password = null;
    var plain = new List<string>();
    foreach (string line in File.ReadAllLines(path).Where(l => l.Trim().Length > 0))
    {
        var m = label.Match(line);
        if (!m.Success) plain.Add(line.Trim());
        else if (m.Groups["key"].Value.StartsWith("pass", StringComparison.OrdinalIgnoreCase)) password = m.Groups["value"].Value;
        else username = m.Groups["value"].Value;
    }
    username ??= plain.ElementAtOrDefault(0);
    password ??= plain.ElementAtOrDefault(username == plain.ElementAtOrDefault(0) ? 1 : 0);
    return (username, password);
}

static byte[] RandomBytes(int count)
{
    var data = new byte[count];
    Random.Shared.NextBytes(data);
    return data;
}

static async Task<(int ExitCode, string Output)> RunCurl(string arguments)
{
    var info = new ProcessStartInfo("curl.exe", "--max-time 60 " + arguments) { RedirectStandardOutput = true, RedirectStandardError = true };
    using var process = Process.Start(info)!;
    string output = await process.StandardOutput.ReadToEndAsync();
    string error = await process.StandardError.ReadToEndAsync();
    await process.WaitForExitAsync();
    return (process.ExitCode, process.ExitCode == 0 ? output : $"exit {process.ExitCode} {error.Trim()} {output.Trim()}");
}

static byte[]? Wait(BlockingCollection<byte[]> queue, int timeoutMs, Func<byte[], bool> match)
{
    var deadline = Environment.TickCount64 + timeoutMs;
    while (true)
    {
        int remaining = (int)(deadline - Environment.TickCount64);
        if (remaining <= 0 || !queue.TryTake(out var packet, remaining)) return null;
        if (match(packet)) return packet;
    }
}

static class Packets
{
    public static byte[] Ipv4(IPAddress source, IPAddress destination, byte protocol, ReadOnlySpan<byte> payload)
    {
        var p = new byte[20 + payload.Length];
        p[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(2), (ushort)p.Length);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(4), (ushort)Random.Shared.Next(65536));
        p[8] = 64;
        p[9] = protocol;
        source.TryWriteBytes(p.AsSpan(12, 4), out _);
        destination.TryWriteBytes(p.AsSpan(16, 4), out _);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(10), Checksum(p.AsSpan(0, 20)));
        payload.CopyTo(p.AsSpan(20));
        return p;
    }

    public static byte[] Udp(IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, ReadOnlySpan<byte> payload)
    {
        var udp = new byte[8 + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(udp, sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(4), (ushort)udp.Length);
        payload.CopyTo(udp.AsSpan(8));
        var pseudo = new byte[12 + udp.Length];
        source.TryWriteBytes(pseudo.AsSpan(0, 4), out _);
        destination.TryWriteBytes(pseudo.AsSpan(4, 4), out _);
        pseudo[9] = 17;
        BinaryPrimitives.WriteUInt16BigEndian(pseudo.AsSpan(10), (ushort)udp.Length);
        udp.CopyTo(pseudo.AsSpan(12));
        ushort sum = Checksum(pseudo);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(6), sum == 0 ? (ushort)0xFFFF : sum);
        return Ipv4(source, destination, 17, udp);
    }

    public static byte[] IcmpEcho(ushort id, ushort sequence)
    {
        var icmp = new byte[8 + 32];
        icmp[0] = 8;
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(4), id);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(6), sequence);
        for (int i = 8; i < icmp.Length; i++) icmp[i] = (byte)('a' + (i - 8) % 26);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2), Checksum(icmp));
        return icmp;
    }

    public static bool IsEchoReply(byte[] p, IPAddress from, ushort id, ushort sequence)
    {
        if (p.Length < 28 || p[0] >> 4 != 4 || p[9] != 1) return false;
        int ihl = (p[0] & 0xF) * 4;
        return new IPAddress(p.AsSpan(12, 4)).Equals(from) && p[ihl] == 0
            && BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(ihl + 4)) == id
            && BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(ihl + 6)) == sequence;
    }

    public static bool IsUdpFrom(byte[] p, IPAddress from, ushort port)
    {
        if (p.Length < 28 || p[0] >> 4 != 4 || p[9] != 17) return false;
        int ihl = (p[0] & 0xF) * 4;
        return new IPAddress(p.AsSpan(12, 4)).Equals(from) && BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(ihl)) == port;
    }

    public static byte[] UdpPayload(byte[] p) => p[((p[0] & 0xF) * 4 + 8)..];

    public static byte[] DnsQuery(ushort id, string name)
    {
        var q = new List<byte>();
        q.AddRange([(byte)(id >> 8), (byte)id, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        foreach (string label in name.Split('.'))
        {
            q.Add((byte)label.Length);
            q.AddRange(Encoding.ASCII.GetBytes(label));
        }
        q.AddRange([0, 0, 1, 0, 1]);
        return [.. q];
    }

    public static List<IPAddress>? ParseDnsAnswer(byte[] m, ushort id)
    {
        if (m.Length < 12 || BinaryPrimitives.ReadUInt16BigEndian(m) != id) return null;
        int questions = BinaryPrimitives.ReadUInt16BigEndian(m.AsSpan(4));
        int answers = BinaryPrimitives.ReadUInt16BigEndian(m.AsSpan(6));
        int p = 12;
        for (int i = 0; i < questions; i++) p = SkipName(m, p) + 4;
        var result = new List<IPAddress>();
        for (int i = 0; i < answers && p < m.Length; i++)
        {
            p = SkipName(m, p);
            int type = BinaryPrimitives.ReadUInt16BigEndian(m.AsSpan(p));
            int length = BinaryPrimitives.ReadUInt16BigEndian(m.AsSpan(p + 8));
            if (type == 1 && length == 4) result.Add(new IPAddress(m.AsSpan(p + 10, 4)));
            p += 10 + length;
        }
        return result;
    }

    private static int SkipName(byte[] m, int p)
    {
        while (p < m.Length)
        {
            int length = m[p];
            if (length == 0) return p + 1;
            if ((length & 0xC0) == 0xC0) return p + 2;
            p += length + 1;
        }
        return p;
    }

    public static ushort Checksum(ReadOnlySpan<byte> data)
    {
        uint sum = 0;
        for (int i = 0; i + 1 < data.Length; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(data[i..]);
        if (data.Length % 2 == 1) sum += (uint)(data[^1] << 8);
        while (sum >> 16 != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }
}
