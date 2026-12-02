using System.Text;

namespace MitmproxyGui.OpenVpn;

public sealed record OvpnRemote(string Host, int Port, string Protocol);

/// <summary>How data-channel payloads are framed for compression (no compression is ever applied).</summary>
public enum CompressionFraming
{
    None,
    /// <summary>comp-lzo no: one 0xFA byte in front of every packet.</summary>
    LzoStub,
    /// <summary>comp-lzo yes/adaptive: like LzoStub, but the peer may send LZO-compressed packets.</summary>
    LzoAdaptive,
    /// <summary>compress / compress stub: 0xFB in front, the first payload byte moved to the end.</summary>
    Stub,
    /// <summary>compress stub-v2: only packets starting with 0x50 get a two-byte escape.</summary>
    StubV2,
}

/// <summary>The parts of an OpenVPN client configuration (.ovpn) this client uses.</summary>
public sealed class OvpnConfig
{
    private static readonly HashSet<string> Ignored = new(StringComparer.Ordinal)
    {
        "client", "nobind", "persist-key", "persist-tun", "fast-io", "pull", "tls-client",
        "route-method", "route-delay", "verb", "mute", "sndbuf", "rcvbuf", "resolv-retry", "mute-replay-warnings",
        "script-security", "auth-nocache", "reneg-sec", "setenv", "explicit-exit-notify", "redirect-gateway",
        "block-outside-dns", "route-nopull", "tls-version-min", "tls-version-max", "tls-cipher", "tls-ciphersuites",
        "tun-mtu-extra", "remote-cert-ku", "remote-cert-eku", "keepalive", "ping", "ping-restart", "ping-exit",
        "dhcp-option", "register-dns", "pull-filter", "connect-retry", "connect-retry-max", "server-poll-timeout",
        "hand-window", "tran-window", "float", "user", "group", "management", "auth-retry", "push-peer-info",
    };

    public List<OvpnRemote> Remotes { get; } = [];
    public string DeviceType { get; private set; } = "tun";
    public string? CaPem { get; private set; }
    public string? CertPem { get; private set; }
    public string? KeyPem { get; private set; }
    public byte[]? TlsAuthKey { get; private set; }
    public int? KeyDirection { get; private set; }
    public bool UsesTlsCrypt { get; private set; }
    public string? Cipher { get; private set; }
    public List<string> DataCiphers { get; } = [];
    public string Auth { get; private set; } = "SHA1";
    public CompressionFraming Compression { get; private set; } = CompressionFraming.None;
    public string? UnsupportedCompression { get; private set; }
    public int? Fragment { get; private set; }
    public int? MssFix { get; private set; }
    public int TunMtu { get; private set; } = 1500;
    public bool AuthUserPass { get; private set; }
    public string? VerifyX509Name { get; private set; }
    public string VerifyX509Type { get; private set; } = "subject";
    public bool RequireNsCertTypeServer { get; private set; }
    public bool RequireServerEku { get; private set; }

    /// <summary>remote-random: start with a random server of the list.</summary>
    public bool RemoteRandom { get; private set; }

    /// <summary>Directives that are neither used nor known to be harmless.</summary>
    public List<string> UnknownDirectives { get; } = [];

    /// <summary>Directives the connection depends on but this client cannot honour.</summary>
    public List<string> UnsupportedDirectives { get; } = [];

    public static OvpnConfig Parse(string text)
    {
        var config = new OvpnConfig();
        string defaultProtocol = "udp";
        int defaultPort = 1194;
        var remotes = new List<(string Host, int? Port, string? Protocol)>();
        string? inlineTlsAuth = null;
        int? tlsAuthDirection = null;

        using var reader = new StringReader(text);
        string? line;
        while ((line = reader.ReadLine()) != null)
        {
            string trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed[0] is '#' or ';') continue;

            if (trimmed.StartsWith('<') && trimmed.EndsWith('>') && !trimmed.StartsWith("</", StringComparison.Ordinal))
            {
                string tag = trimmed[1..^1];
                var content = new StringBuilder();
                string? inner;
                while ((inner = reader.ReadLine()) != null && inner.Trim() != $"</{tag}>") content.AppendLine(inner);
                switch (tag)
                {
                    case "ca": config.CaPem = content.ToString(); break;
                    case "cert": config.CertPem = content.ToString(); break;
                    case "key": config.KeyPem = content.ToString(); break;
                    case "tls-auth": inlineTlsAuth = content.ToString(); break;
                    case "tls-crypt" or "tls-crypt-v2": config.UsesTlsCrypt = true; break;
                    default: config.UnknownDirectives.Add($"<{tag}>"); break;
                }
                continue;
            }

            var a = Tokenize(trimmed);
            if (a.Count == 0) continue;
            string name = a[0];
            string Arg(int i) => i < a.Count ? a[i] : "";
            switch (name)
            {
                case "remote":
                    remotes.Add((Arg(1), int.TryParse(Arg(2), out int rp) ? rp : null, a.Count > 3 ? a[3] : null));
                    break;
                case "proto": defaultProtocol = Arg(1); break;
                case "port" or "rport": if (int.TryParse(Arg(1), out int p)) defaultPort = p; break;
                case "dev": config.DeviceType = Arg(1).StartsWith("tap", StringComparison.Ordinal) ? "tap" : "tun"; break;
                case "dev-type": config.DeviceType = Arg(1); break;
                case "cipher": config.Cipher = Arg(1).ToUpperInvariant(); break;
                case "data-ciphers" or "ncp-ciphers":
                    config.DataCiphers.AddRange(Arg(1).Split(':', StringSplitOptions.RemoveEmptyEntries).Select(c => c.ToUpperInvariant()));
                    break;
                case "auth": config.Auth = Arg(1).ToUpperInvariant(); break;
                case "comp-lzo":
                    config.Compression = Arg(1) == "no" ? CompressionFraming.LzoStub : CompressionFraming.LzoAdaptive;
                    break;
                case "compress":
                    config.Compression = Arg(1) switch
                    {
                        "" or "stub" => CompressionFraming.Stub,
                        "stub-v2" => CompressionFraming.StubV2,
                        _ => config.Compression,
                    };
                    if (Arg(1) is not ("" or "stub" or "stub-v2")) config.UnsupportedCompression = Arg(1);
                    break;
                case "fragment": if (int.TryParse(Arg(1), out int f)) config.Fragment = f; break;
                case "mssfix": config.MssFix = int.TryParse(Arg(1), out int m) ? m : 1492; break;
                case "tun-mtu": if (int.TryParse(Arg(1), out int mtu)) config.TunMtu = mtu; break;
                case "auth-user-pass": config.AuthUserPass = true; break;
                case "verify-x509-name":
                    config.VerifyX509Name = Arg(1);
                    if (a.Count > 2) config.VerifyX509Type = a[2];
                    break;
                case "ns-cert-type": config.RequireNsCertTypeServer = Arg(1) == "server"; break;
                case "remote-cert-tls": config.RequireServerEku = Arg(1) == "server"; break;
                case "key-direction": if (int.TryParse(Arg(1), out int kd)) config.KeyDirection = kd; break;
                case "tls-auth":
                    if (a.Count > 2 && int.TryParse(a[2], out int td)) tlsAuthDirection = td;
                    if (Arg(1) != "[inline]") config.UnsupportedDirectives.Add("'tls-auth <file>' (paste the key inline as <tls-auth>…</tls-auth>)");
                    break;
                case "tls-crypt" or "tls-crypt-v2": config.UsesTlsCrypt = true; break;
                case "ca" or "cert" or "key":
                    if (Arg(1) != "[inline]") config.UnsupportedDirectives.Add($"'{name} <file>' (paste it inline as <{name}>…</{name}>)");
                    break;
                case "remote-random": config.RemoteRandom = true; break;
                case "http-proxy" or "socks-proxy" or "secret" or "pkcs12" or "cryptoapicert":
                    config.UnsupportedDirectives.Add($"'{name}'");
                    break;
                default:
                    if (!Ignored.Contains(name)) config.UnknownDirectives.Add(name);
                    break;
            }
        }

        foreach (var (host, port, protocol) in remotes)
        {
            string proto = (protocol ?? defaultProtocol).ToLowerInvariant();
            proto = proto.StartsWith("udp", StringComparison.Ordinal) ? "udp" : proto.StartsWith("tcp", StringComparison.Ordinal) ? "tcp" : proto;
            config.Remotes.Add(new OvpnRemote(host, port ?? defaultPort, proto));
        }
        if (inlineTlsAuth != null)
        {
            config.TlsAuthKey = ParseStaticKey(inlineTlsAuth);
            config.KeyDirection = tlsAuthDirection ?? config.KeyDirection;
        }
        return config;
    }

    /// <summary>Problems that prevent this client from using the configuration.</summary>
    public IEnumerable<string> Validate()
    {
        if (Remotes.Count == 0) yield return "no 'remote' server";
        else if (Remotes.All(r => r.Protocol != "udp")) yield return "only UDP servers are supported";
        if (DeviceType != "tun") yield return "only 'dev tun' is supported";
        if (UsesTlsCrypt) yield return "tls-crypt is not supported yet";
        if (CaPem is null) yield return "no CA certificate (<ca>)";
        if ((CertPem is null) != (KeyPem is null)) yield return "<cert> and <key> must be given together";
        if (UnsupportedCompression is { } c) yield return $"compression '{c}' is not supported";
        foreach (string directive in UnsupportedDirectives) yield return $"{directive} is not supported";
    }

    private static byte[] ParseStaticKey(string text)
    {
        var hex = new StringBuilder();
        bool inside = false;
        foreach (string raw in text.Split('\n'))
        {
            string line = raw.Trim();
            if (line.StartsWith("-----BEGIN", StringComparison.Ordinal)) { inside = true; continue; }
            if (line.StartsWith("-----END", StringComparison.Ordinal)) break;
            if (inside) hex.Append(line);
        }
        try
        {
            return Convert.FromHexString(hex.ToString());
        }
        catch (FormatException ex)
        {
            throw new OpenVpnException("the tls-auth key is not a valid OpenVPN static key", ex);
        }
    }

    private static List<string> Tokenize(string line)
    {
        var tokens = new List<string>();
        var current = new StringBuilder();
        bool inToken = false;
        char quote = '\0';
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (quote != '\0')
            {
                if (c == quote) quote = '\0';
                else if (c == '\\' && quote == '"' && i + 1 < line.Length) current.Append(line[++i]);
                else current.Append(c);
                continue;
            }
            if (c is '"' or '\'') { quote = c; inToken = true; continue; }
            if (char.IsWhiteSpace(c))
            {
                if (inToken) { tokens.Add(current.ToString()); current.Clear(); inToken = false; }
                continue;
            }
            if (c is '#' or ';' && !inToken) break;
            current.Append(c);
            inToken = true;
        }
        if (inToken) tokens.Add(current.ToString());
        return tokens;
    }
}
