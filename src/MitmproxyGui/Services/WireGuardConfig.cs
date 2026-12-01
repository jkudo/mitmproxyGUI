using System.Text;

namespace MitmproxyGui.Services;

/// <summary>A WireGuard client configuration produced by mitmproxy's wireguard mode.</summary>
public sealed record WireGuardClientConfig(string Mode, string Text);

/// <summary>Edits and converts WireGuard client configuration text.</summary>
public static class WireGuardConfigText
{
    public const string WslInterfaceName = "mitm";

    /// <summary>Returns the value of "Key = value" (first occurrence) or null.</summary>
    public static string? GetValue(string conf, string key)
    {
        foreach (var line in Lines(conf))
        {
            if (KeyOf(line) is { } k && k.Equals(key, StringComparison.OrdinalIgnoreCase))
                return line[(line.IndexOf('=') + 1)..].Trim();
        }
        return null;
    }

    /// <summary>Port part of the Endpoint ("host:port" or "[v6]:port").</summary>
    public static string? EndpointPort(string conf)
    {
        var endpoint = GetValue(conf, "Endpoint");
        if (endpoint is null) return null;
        var colon = endpoint.LastIndexOf(':');
        return colon >= 0 && colon < endpoint.Length - 1 ? endpoint[(colon + 1)..] : null;
    }

    /// <summary>Replaces Endpoint / AllowedIPs and optionally drops the DNS line.</summary>
    public static string Transform(string conf, string? endpoint, string? allowedIps, bool includeDns)
    {
        var sb = new StringBuilder();
        foreach (var line in Lines(conf))
        {
            var key = KeyOf(line);
            if (key is not null && key.Equals("DNS", StringComparison.OrdinalIgnoreCase) && !includeDns)
                continue;
            if (key is not null && key.Equals("Endpoint", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(endpoint))
                sb.Append("Endpoint = ").Append(endpoint.Trim()).Append('\n');
            else if (key is not null && key.Equals("AllowedIPs", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(allowedIps))
                sb.Append("AllowedIPs = ").Append(allowedIps.Trim()).Append('\n');
            else
                sb.Append(line).Append('\n');
        }
        return sb.ToString().Trim() + "\n";
    }

    /// <summary>
    /// Shell commands that install the configuration in a WSL distribution and bring the tunnel up.
    /// The DNS line must already be removed (wg-quick would need resolvconf for it).
    /// Everything is wrapped in { ... } so that a sudo password prompt does not swallow
    /// the remaining pasted lines.
    /// </summary>
    public static string WslCommands(string conf, string caPemWindowsPath)
    {
        var name = WslInterfaceName;
        var sb = new StringBuilder();
        sb.Append("# mitmproxy GUI: route the traffic of this WSL distribution through mitmproxy (WireGuard)\n");
        sb.Append("# Paste and press Enter. Type your password if sudo asks for it.\n");
        sb.Append("{\n");
        sb.Append("command -v wg-quick > /dev/null || { sudo apt-get update && sudo apt-get install -y wireguard-tools; }\n");
        sb.Append("sudo mkdir -p /etc/wireguard\n");
        sb.Append($"sudo tee /etc/wireguard/{name}.conf > /dev/null <<'EOF'\n");
        sb.Append(AdaptForWgQuick(conf).Trim()).Append('\n');
        sb.Append("EOF\n");
        sb.Append($"sudo chmod 600 /etc/wireguard/{name}.conf\n");
        sb.Append("# Trust the mitmproxy CA so that HTTPS can be decrypted\n");
        sb.Append($"sudo cp '{ToWslPath(caPemWindowsPath)}' /usr/local/share/ca-certificates/mitmproxy.crt\n");
        sb.Append("sudo update-ca-certificates > /dev/null\n");
        sb.Append($"# Connect (disconnect with: sudo wg-quick down {name})\n");
        sb.Append($"sudo wg-quick down {name} > /dev/null 2>&1\n");
        sb.Append($"sudo wg-quick up {name} && sudo wg show {name}\n");
        sb.Append("}\n");
        return sb.ToString();
    }

    /// <summary>
    /// For a full tunnel (0.0.0.0/0) wg-quick installs nftables/iptables rules, which fails on
    /// distributions without those tools. Use "Table = off" and add the routes ourselves instead
    /// (0.0.0.0/1 + 128.0.0.0/1 are more specific than the default route). The endpoint and
    /// local addresses keep working because they are resolved before the main table.
    /// </summary>
    public static string AdaptForWgQuick(string conf)
    {
        var allowed = (GetValue(conf, "AllowedIPs") ?? "")
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (!allowed.Contains("0.0.0.0/0") || GetValue(conf, "Table") is not null)
            return conf;

        var extra = new List<string>
        {
            "# Add the routes ourselves so that this also works without nftables / iptables",
            "Table = off",
        };
        foreach (var entry in allowed)
        {
            if (entry == "0.0.0.0/0")
            {
                extra.Add("PostUp = ip -4 route add 0.0.0.0/1 dev %i");
                extra.Add("PostUp = ip -4 route add 128.0.0.0/1 dev %i");
            }
            else if (entry == "::/0")
            {
                extra.Add("PostUp = ip -6 route add ::/1 dev %i");
                extra.Add("PostUp = ip -6 route add 8000::/1 dev %i");
            }
            else
            {
                extra.Add($"PostUp = ip {(entry.Contains(':') ? "-6" : "-4")} route add {entry} dev %i");
            }
        }

        var lines = Lines(conf).ToList();
        var peer = lines.FindIndex(l => l.Trim().Equals("[Peer]", StringComparison.OrdinalIgnoreCase));
        if (peer < 0) peer = lines.Count;
        var insertAt = peer;
        while (insertAt > 0 && lines[insertAt - 1].Trim().Length == 0)
            insertAt--;
        lines.InsertRange(insertAt, extra);
        return string.Join("\n", lines).Trim() + "\n";
    }

    /// <summary>C:\Users\me\x -> /mnt/c/Users/me/x</summary>
    public static string ToWslPath(string windowsPath)
    {
        if (windowsPath.Length >= 2 && windowsPath[1] == ':')
            return "/mnt/" + char.ToLowerInvariant(windowsPath[0]) + windowsPath[2..].Replace('\\', '/');
        return windowsPath.Replace('\\', '/');
    }

    private static IEnumerable<string> Lines(string conf) =>
        conf.Replace("\r\n", "\n").Split('\n').Select(l => l.TrimEnd());

    private static string? KeyOf(string line)
    {
        var trimmed = line.TrimStart();
        if (trimmed.StartsWith('[') || trimmed.StartsWith('#')) return null;
        var eq = trimmed.IndexOf('=');
        return eq > 0 ? trimmed[..eq].Trim() : null;
    }
}
