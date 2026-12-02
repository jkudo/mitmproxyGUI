using System.Text.Json;
using System.Text.Json.Serialization;

namespace MitmproxyGui.Backend;

/// <summary>JSON settings shared by the bridge protocol (snake_case on the wire).</summary>
public static class BridgeJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        NumberHandling = JsonNumberHandling.AllowReadingFromString,
    };
}

/// <summary>Envelope of every message sent by the addon.</summary>
public sealed class BridgeMessage
{
    public string Type { get; set; } = "";
    public string? Event { get; set; }
    public FlowDto? Flow { get; set; }
    public string? Id { get; set; }
    public WsMessageDto? Message { get; set; }
    public int? Rid { get; set; }
    public bool Ok { get; set; }
    public JsonElement Data { get; set; }
    public string? Error { get; set; }
    public string? Token { get; set; }
    public string? Version { get; set; }
    public int? Pid { get; set; }
}

public sealed class FlowDto
{
    public string Id { get; set; } = "";
    public bool Intercepted { get; set; }
    public string? IsReplay { get; set; }
    public bool Live { get; set; }
    public string? Error { get; set; }
    public double? TimestampCreated { get; set; }
    public ConnDto? Client { get; set; }
    public ConnDto? Server { get; set; }
    public RequestDto? Request { get; set; }
    public ResponseDto? Response { get; set; }
    public WebSocketDto? Websocket { get; set; }
    public bool? ViewMatch { get; set; }

    /// <summary>The block-list rule that blocked this flow, if any.</summary>
    public string? Blocked { get; set; }
}

public sealed class BodyDto
{
    /// <summary>Size on the wire (still content-encoded). Null when the body was streamed.</summary>
    public long? RawSize { get; set; }
    /// <summary>Decoded size.</summary>
    public long? Size { get; set; }
    /// <summary>Decoded content (possibly truncated).</summary>
    public byte[]? Data { get; set; }
    public bool Truncated { get; set; }
}

public abstract class HttpMessageDto
{
    public string? HttpVersion { get; set; }
    public List<string[]>? Headers { get; set; }
    public double? TimestampStart { get; set; }
    public double? TimestampEnd { get; set; }
    public BodyDto? Body { get; set; }

    public string? GetHeader(string name)
    {
        if (Headers is null) return null;
        foreach (var h in Headers)
        {
            if (h.Length == 2 && string.Equals(h[0], name, StringComparison.OrdinalIgnoreCase))
                return h[1];
        }
        return null;
    }

    [JsonIgnore]
    public string ContentType => GetHeader("content-type") ?? "";
}

public sealed class RequestDto : HttpMessageDto
{
    public string Method { get; set; } = "";
    public string Scheme { get; set; } = "";
    public string Host { get; set; } = "";
    public int Port { get; set; }
    public string Path { get; set; } = "";
    public string Url { get; set; } = "";
    public string PrettyUrl { get; set; } = "";
}

public sealed class ResponseDto : HttpMessageDto
{
    public int StatusCode { get; set; }
    public string? Reason { get; set; }
}

public sealed class ConnDto
{
    public string? Address { get; set; }
    public string? Peer { get; set; }
    public bool Tls { get; set; }
    public string? TlsVersion { get; set; }
    public string? Sni { get; set; }
    public string? Cipher { get; set; }
    public string? Alpn { get; set; }
    public double? TimestampStart { get; set; }
    public double? TimestampTcpSetup { get; set; }
    public double? TimestampTlsSetup { get; set; }
    public double? TimestampEnd { get; set; }

    /// <summary>Server connections only: proxy the connection was routed through.</summary>
    public string? Via { get; set; }
}

public sealed class WebSocketDto
{
    public bool Closed { get; set; }
    public int? CloseCode { get; set; }
    public string? CloseReason { get; set; }
    public bool? ClosedByClient { get; set; }
    public int MessageCount { get; set; }
}

public sealed class WsMessageDto
{
    public bool FromClient { get; set; }
    public bool IsText { get; set; }
    public double Timestamp { get; set; }
    public long Size { get; set; }
    public byte[]? Data { get; set; }
    public bool Truncated { get; set; }
    public bool Dropped { get; set; }
}

/// <summary>Changes to a request. Only non-null members are sent.</summary>
public sealed class RequestEdit
{
    public string? Method { get; set; }
    public string? Url { get; set; }
    public List<string[]>? Headers { get; set; }
    public byte[]? Body { get; set; }

    [JsonIgnore]
    public bool IsEmpty => Method is null && Url is null && Headers is null && Body is null;
}

/// <summary>Changes to a response. Only non-null members are sent.</summary>
public sealed class ResponseEdit
{
    public int? StatusCode { get; set; }
    public string? Reason { get; set; }
    public List<string[]>? Headers { get; set; }
    public byte[]? Body { get; set; }

    [JsonIgnore]
    public bool IsEmpty => StatusCode is null && Reason is null && Headers is null && Body is null;
}

/// <summary>A command failed inside the addon (or the backend went away).</summary>
public sealed class BackendCommandException(string message) : Exception(message);
