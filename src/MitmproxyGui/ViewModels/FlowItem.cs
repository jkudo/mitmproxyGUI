using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;
using MitmproxyGui.Backend;
using MitmproxyGui.Services;

namespace MitmproxyGui.ViewModels;

/// <summary>One HTTP flow as shown in the flow list.</summary>
public sealed class FlowItem : ObservableObject
{
    private bool _viewMatch = true;
    private bool _initialized;

    public FlowItem(string id, int index)
    {
        Id = id;
        Index = index;
        Created = DateTime.Now;
    }

    public string Id { get; }
    public int Index { get; }
    public DateTime Created { get; private set; }

    public RequestDto? Request { get; private set; }
    public ResponseDto? Response { get; private set; }
    public ConnDto? Client { get; private set; }
    public ConnDto? Server { get; private set; }
    public string? Error { get; private set; }
    public bool Intercepted { get; private set; }
    public string? IsReplay { get; private set; }
    public bool Live { get; private set; }
    public WebSocketDto? WebSocket { get; private set; }
    public ObservableCollection<WsMessageItem> WsMessages { get; } = [];

    /// <summary>The block-list rule that blocked this flow (null = not blocked).</summary>
    public string? Blocked { get; private set; }
    public bool IsBlocked => Blocked is not null;

    /// <summary>Result of the mitmproxy filter expression (evaluated by the backend).</summary>
    public bool ViewMatch
    {
        get => _viewMatch;
        set => SetProperty(ref _viewMatch, value);
    }

    // ---- derived display values (recomputed in Apply) ----
    public string TimeText => Created.ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture);
    public string Method => Request?.Method ?? "";
    public string UrlText { get; private set; } = "";
    public string HostText { get; private set; } = "";
    public string PathText { get; private set; } = "";
    public string StatusText { get; private set; } = "";
    public int StatusCode => Response?.StatusCode ?? 0;

    /// <summary>pending | ok | redirect | client-error | server-error | error</summary>
    public string StatusKind { get; private set; } = "pending";

    public string ContentTypeText => HttpFormat.MediaType(Response?.ContentType);
    public long SizeBytes => Response?.Body?.RawSize ?? -1;
    public string SizeText => Response?.Body is { } b ? HttpFormat.FormatSize(b.RawSize ?? b.Size) : "";
    public double DurationMs { get; private set; } = -1;
    public string DurationText => DurationMs < 0 ? "" : DurationMs.ToString("0", CultureInfo.InvariantCulture) + " ms";

    /// <summary>Segoe Fluent Icons glyph describing the state.</summary>
    public string StateGlyph =>
        Intercepted ? "" // pause
        : Blocked is not null ? "" // blocked
        : Error is not null ? "" // cancel
        : WebSocket is not null ? "" // switch
        : IsReplay is not null ? "" // refresh
        : Response is null ? "" // more (pending)
        : "";

    public bool IsWebSocket => WebSocket is not null;
    public bool IsResponseIntercepted => Intercepted && Response is not null;
    public string InterceptPhaseText => IsResponseIntercepted ? "Response" : "Request";
    public string SearchText { get; private set; } = "";

    public string SummaryText => Request is null
        ? ""
        : Response is not null
            ? $"{Request.Method} {UrlText}  →  {Response.StatusCode} {Response.Reason}"
            : Error is not null
                ? $"{Request.Method} {UrlText}  →  {Error}"
                : $"{Request.Method} {UrlText}";

    public string ResponsePlaceholder =>
        Error is not null ? $"Error: {Error}" : Intercepted ? "(the request is intercepted)" : "(waiting for the response)";

    public void Apply(FlowDto dto)
    {
        if (dto.Request is not null)
        {
            // the body is only sent when it changed
            dto.Request.Body ??= Request?.Body;
            Request = dto.Request;
        }
        if (dto.Response is not null)
        {
            dto.Response.Body ??= Response?.Body;
            Response = dto.Response;
        }
        if (!_initialized && dto.TimestampCreated is { } created)
            Created = HttpFormat.FromUnix(created);
        _initialized = true;
        Client = dto.Client ?? Client;
        Server = dto.Server ?? Server;
        Error = dto.Error;
        Intercepted = dto.Intercepted;
        IsReplay = dto.IsReplay;
        Live = dto.Live;
        WebSocket = dto.Websocket ?? WebSocket;
        Blocked = dto.Blocked ?? Blocked;
        if (dto.ViewMatch is { } vm)
            ViewMatch = vm;
        Recompute();
        OnPropertyChanged(string.Empty);
    }

    public void AddWebSocketMessage(WsMessageDto message) => WsMessages.Add(new WsMessageItem(message));

    private void Recompute()
    {
        var r = Request;
        UrlText = r is null ? "" : string.IsNullOrEmpty(r.PrettyUrl) ? r.Url : r.PrettyUrl;
        if (r is not null && Uri.TryCreate(UrlText, UriKind.Absolute, out var uri))
        {
            HostText = uri.IsDefaultPort ? uri.Host : $"{uri.Host}:{uri.Port}";
            PathText = uri.PathAndQuery;
        }
        else
        {
            HostText = r?.Host ?? "";
            PathText = r?.Path ?? "";
        }

        if (Response is { } resp)
        {
            StatusText = resp.StatusCode.ToString(CultureInfo.InvariantCulture);
            StatusKind = resp.StatusCode switch
            {
                >= 500 => "server-error",
                >= 400 => "client-error",
                >= 300 => "redirect",
                _ => "ok",
            };
        }
        else
        {
            StatusText = Error is not null ? "ERR" : Intercepted ? "⏸" : "…";
            StatusKind = Error is not null ? "error" : "pending";
        }
        if (Error is not null)
            StatusKind = "error";
        if (Blocked is not null)
        {
            StatusText = "Blocked";
            StatusKind = "blocked";
        }

        DurationMs = r?.TimestampStart is { } start && Response?.TimestampEnd is { } end
            ? Math.Max(0, (end - start) * 1000)
            : -1;

        SearchText = $"{Method} {UrlText} {StatusText} {ContentTypeText} {Error} {Blocked}";
    }

    public string DetailsText
    {
        get
        {
            var sb = new StringBuilder();
            sb.AppendLine($"Flow ID            : {Id}");
            if (IsReplay is not null) sb.AppendLine($"Replay             : {IsReplay}");
            if (Error is not null) sb.AppendLine($"Error              : {Error}");
            if (Blocked is not null) sb.AppendLine($"Blocked by rule    : {Blocked}  (answered locally with 403)");
            sb.AppendLine();
            AppendConn(sb, "Client connection", Client, isServer: false);
            sb.AppendLine();
            AppendConn(sb, "Server connection", Server, isServer: true);
            sb.AppendLine();
            sb.AppendLine("■ Timing");
            sb.AppendLine($"  Request start    : {HttpFormat.FormatTimestamp(Request?.TimestampStart)}");
            sb.AppendLine($"  Request end      : {HttpFormat.FormatTimestamp(Request?.TimestampEnd)}");
            sb.AppendLine($"  Response start   : {HttpFormat.FormatTimestamp(Response?.TimestampStart)}");
            sb.AppendLine($"  Response end     : {HttpFormat.FormatTimestamp(Response?.TimestampEnd)}");
            if (Request?.TimestampEnd is { } reqEnd && Response?.TimestampStart is { } respStart)
                sb.AppendLine($"  Waiting (TTFB)   : {Math.Max(0, (respStart - reqEnd) * 1000):0} ms");
            if (DurationMs >= 0)
                sb.AppendLine($"  Total            : {DurationMs:0} ms");
            if (WebSocket is { } ws)
            {
                sb.AppendLine();
                sb.AppendLine("■ WebSocket");
                sb.AppendLine($"  Messages         : {ws.MessageCount}");
                sb.AppendLine($"  Closed           : {(ws.Closed ? $"yes (code={ws.CloseCode}, {ws.CloseReason}, by {(ws.ClosedByClient == true ? "client" : "server")})" : "no")}");
            }
            return sb.ToString();
        }
    }

    private static void AppendConn(StringBuilder sb, string title, ConnDto? c, bool isServer)
    {
        sb.AppendLine($"■ {title}");
        if (c is null)
        {
            sb.AppendLine("  (none)");
            return;
        }
        sb.AppendLine($"  Address          : {c.Address ?? "-"}");
        if (isServer && c.Via is not null)
            sb.AppendLine($"  Via proxy        : {c.Via}");
        if (isServer && c.Peer is not null && c.Peer != c.Address)
            sb.AppendLine($"  Peer IP          : {c.Peer}");
        sb.AppendLine($"  TLS              : {(c.Tls ? $"{c.TlsVersion}  {c.Cipher}" : "none")}");
        if (c.Sni is not null) sb.AppendLine($"  SNI              : {c.Sni}");
        if (c.Alpn is not null) sb.AppendLine($"  ALPN             : {c.Alpn}");
        sb.AppendLine($"  Connected        : {HttpFormat.FormatTimestamp(c.TimestampStart)}");
        if (isServer && c.TimestampTcpSetup is { } tcp && c.TimestampStart is { } st)
            sb.AppendLine($"  TCP setup        : {(tcp - st) * 1000:0} ms");
        if (c.TimestampTlsSetup is { } tls && (c.TimestampTcpSetup ?? c.TimestampStart) is { } basis)
            sb.AppendLine($"  TLS handshake    : {(tls - basis) * 1000:0} ms");
    }
}

public sealed class WsMessageItem(WsMessageDto dto)
{
    public WsMessageDto Dto { get; } = dto;
    public string Direction => Dto.FromClient ? "↑ sent" : "↓ received";
    public string TimeText => HttpFormat.FromUnix(Dto.Timestamp).ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture);
    public string TypeText => Dto.IsText ? "text" : "binary";
    public string SizeText => HttpFormat.FormatSize(Dto.Size);

    public string Preview
    {
        get
        {
            var data = Dto.Data ?? [];
            if (!Dto.IsText) return HttpFormat.HexDump(data, 16).Split('\n')[0];
            var text = Encoding.UTF8.GetString(data, 0, Math.Min(data.Length, 300));
            return text.ReplaceLineEndings(" ");
        }
    }

    public string FullText
    {
        get
        {
            var data = Dto.Data ?? [];
            var text = Dto.IsText
                ? HttpFormat.TryPrettyJson(Encoding.UTF8.GetString(data)) ?? Encoding.UTF8.GetString(data)
                : HttpFormat.HexDump(data, 256 * 1024);
            return Dto.Truncated ? text + "\n[... truncated]" : text;
        }
    }
}
