using System.Net;

namespace MitmproxyGui.OpenVpn;

/// <summary>The options the server pushed in PUSH_REPLY.</summary>
public sealed class PushReply
{
    private PushReply(List<string> options)
    {
        Options = options;
    }

    public IReadOnlyList<string> Options { get; }
    public IPAddress? LocalAddress { get; private set; }
    /// <summary>Netmask (topology subnet) or the peer address (net30 / p2p) of 'ifconfig'.</summary>
    public IPAddress? IfconfigSecond { get; private set; }
    public IPAddress? RouteGateway { get; private set; }
    public string? Topology { get; private set; }
    public List<IPAddress> DnsServers { get; } = [];
    public int? PeerId { get; private set; }
    public string? Cipher { get; private set; }
    public int? Ping { get; private set; }
    public int? PingRestart { get; private set; }
    public int? TunMtu { get; private set; }
    public CompressionFraming? Compression { get; private set; }

    public static PushReply Parse(IEnumerable<string> options)
    {
        var reply = new PushReply([.. options.Select(o => o.Trim()).Where(o => o.Length > 0)]);
        foreach (string option in reply.Options)
        {
            string[] a = option.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            string Arg(int i) => i < a.Length ? a[i] : "";
            switch (a[0])
            {
                case "ifconfig":
                    reply.LocalAddress = IPAddress.TryParse(Arg(1), out var local) ? local : null;
                    reply.IfconfigSecond = IPAddress.TryParse(Arg(2), out var second) ? second : null;
                    break;
                case "route-gateway": reply.RouteGateway = IPAddress.TryParse(Arg(1), out var gw) ? gw : null; break;
                case "topology": reply.Topology = Arg(1); break;
                case "dhcp-option" when Arg(1) is "DNS" or "DNS6":
                    if (IPAddress.TryParse(Arg(2), out var dns)) reply.DnsServers.Add(dns);
                    break;
                case "dns" when Arg(1) == "server" && Arg(3) == "address":
                    foreach (string address in a.Skip(4))
                        if (IPAddress.TryParse(address, out var d)) reply.DnsServers.Add(d);
                    break;
                case "peer-id": reply.PeerId = int.TryParse(Arg(1), out int id) ? id : null; break;
                case "cipher": reply.Cipher = Arg(1).ToUpperInvariant(); break;
                case "ping": reply.Ping = int.TryParse(Arg(1), out int ping) ? ping : null; break;
                case "ping-restart": reply.PingRestart = int.TryParse(Arg(1), out int restart) ? restart : null; break;
                case "tun-mtu": reply.TunMtu = int.TryParse(Arg(1), out int mtu) ? mtu : null; break;
                case "comp-lzo": reply.Compression = Arg(1) == "no" ? CompressionFraming.LzoStub : CompressionFraming.LzoAdaptive; break;
                case "compress":
                    reply.Compression = Arg(1) switch
                    {
                        "" or "stub" => CompressionFraming.Stub,
                        "stub-v2" => CompressionFraming.StubV2,
                        _ => throw new OpenVpnException($"the server requires compression '{Arg(1)}', which is not supported"),
                    };
                    break;
            }
        }
        return reply;
    }

    /// <summary>The pushed options with credentials (auth-token) masked, for logs.</summary>
    public override string ToString() =>
        string.Join(", ", Options.Select(o => o.StartsWith("auth-token", StringComparison.Ordinal) ? o.Split(' ')[0] + " ***" : o));
}
