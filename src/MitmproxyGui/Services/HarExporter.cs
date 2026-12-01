using System.Globalization;
using System.IO;
using System.Reflection;
using System.Text.Encodings.Web;
using System.Text.Json;
using MitmproxyGui.Backend;
using MitmproxyGui.ViewModels;

namespace MitmproxyGui.Services;

/// <summary>Writes flows as an HTTP Archive (HAR 1.2) file.</summary>
public static class HarExporter
{
    public static int Export(string path, IEnumerable<FlowItem> flows)
    {
        var count = 0;
        using var fs = File.Create(path);
        using var w = new Utf8JsonWriter(fs, new JsonWriterOptions
        {
            Indented = true,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        });
        w.WriteStartObject();
        w.WriteStartObject("log");
        w.WriteString("version", "1.2");
        w.WriteStartObject("creator");
        w.WriteString("name", "mitmproxy GUI");
        w.WriteString("version", Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "1.0");
        w.WriteEndObject();
        w.WriteStartArray("entries");
        foreach (var flow in flows)
        {
            if (flow.Request is null) continue;
            WriteEntry(w, flow, flow.Request, flow.Response);
            count++;
        }
        w.WriteEndArray();
        w.WriteEndObject();
        w.WriteEndObject();
        return count;
    }

    private static void WriteEntry(Utf8JsonWriter w, FlowItem flow, RequestDto req, ResponseDto? resp)
    {
        var start = req.TimestampStart ?? 0;
        w.WriteStartObject();
        w.WriteString("startedDateTime",
            DateTimeOffset.FromUnixTimeMilliseconds((long)(start * 1000)).ToLocalTime()
                .ToString("yyyy-MM-ddTHH:mm:ss.fffzzz", CultureInfo.InvariantCulture));
        w.WriteNumber("time", Math.Round(Math.Max(0, flow.DurationMs), 3));

        // request
        w.WriteStartObject("request");
        w.WriteString("method", req.Method);
        w.WriteString("url", flow.UrlText);
        w.WriteString("httpVersion", req.HttpVersion ?? "HTTP/1.1");
        WriteCookies(w, req.GetHeader("cookie"));
        WriteHeaders(w, req.Headers);
        w.WriteStartArray("queryString");
        if (Uri.TryCreate(flow.UrlText, UriKind.Absolute, out var uri) && uri.Query.Length > 1)
        {
            foreach (var pair in uri.Query[1..].Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var eq = pair.IndexOf('=');
                w.WriteStartObject();
                w.WriteString("name", Unescape(eq < 0 ? pair : pair[..eq]));
                w.WriteString("value", eq < 0 ? "" : Unescape(pair[(eq + 1)..]));
                w.WriteEndObject();
            }
        }
        w.WriteEndArray();
        var reqData = req.Body?.Data;
        if (reqData is { Length: > 0 })
        {
            w.WriteStartObject("postData");
            w.WriteString("mimeType", req.ContentType);
            w.WriteString("text", HttpFormat.LooksLikeText(reqData) || HttpFormat.CharsetEncoding(req.ContentType) is not null
                ? HttpFormat.DecodeText(reqData, req.ContentType)
                : Convert.ToBase64String(reqData));
            w.WriteEndObject();
        }
        w.WriteNumber("headersSize", -1);
        w.WriteNumber("bodySize", req.Body?.RawSize ?? 0);
        w.WriteEndObject();

        // response
        w.WriteStartObject("response");
        w.WriteNumber("status", resp?.StatusCode ?? 0);
        w.WriteString("statusText", resp?.Reason ?? "");
        w.WriteString("httpVersion", resp?.HttpVersion ?? "");
        w.WriteStartArray("cookies");
        w.WriteEndArray();
        WriteHeaders(w, resp?.Headers);
        w.WriteStartObject("content");
        var respData = resp?.Body?.Data;
        w.WriteNumber("size", resp?.Body?.Size ?? 0);
        w.WriteString("mimeType", resp?.ContentType is { Length: > 0 } ct ? ct : "x-unknown");
        if (respData is { Length: > 0 })
        {
            if (HttpFormat.LooksLikeText(respData) || HttpFormat.CharsetEncoding(resp!.ContentType) is not null)
            {
                w.WriteString("text", HttpFormat.DecodeText(respData, resp!.ContentType));
            }
            else
            {
                w.WriteString("text", Convert.ToBase64String(respData));
                w.WriteString("encoding", "base64");
            }
        }
        if (resp?.Body?.Truncated == true)
            w.WriteString("comment", "truncated by mitmproxy GUI");
        w.WriteEndObject();
        w.WriteString("redirectURL", resp?.GetHeader("location") ?? "");
        w.WriteNumber("headersSize", -1);
        w.WriteNumber("bodySize", resp?.Body?.RawSize ?? -1);
        w.WriteEndObject();

        w.WriteStartObject("cache");
        w.WriteEndObject();

        w.WriteStartObject("timings");
        w.WriteNumber("blocked", -1);
        w.WriteNumber("dns", -1);
        w.WriteNumber("connect", -1);
        w.WriteNumber("ssl", -1);
        w.WriteNumber("send", Ms(req.TimestampStart, req.TimestampEnd));
        w.WriteNumber("wait", Ms(req.TimestampEnd, resp?.TimestampStart));
        w.WriteNumber("receive", Ms(resp?.TimestampStart, resp?.TimestampEnd));
        w.WriteEndObject();

        if (flow.Server?.Peer is { } peer)
            w.WriteString("serverIPAddress", StripPort(peer));
        if (flow.Error is not null)
            w.WriteString("_error", flow.Error);
        w.WriteEndObject();
    }

    private static double Ms(double? from, double? to) =>
        from is { } a && to is { } b ? Math.Round(Math.Max(0, (b - a) * 1000), 3) : 0;

    private static string StripPort(string address)
    {
        if (address.StartsWith('['))
        {
            var end = address.IndexOf(']');
            return end > 0 ? address[1..end] : address;
        }
        var colon = address.LastIndexOf(':');
        return colon > 0 ? address[..colon] : address;
    }

    private static string Unescape(string s)
    {
        try
        {
            return Uri.UnescapeDataString(s.Replace('+', ' '));
        }
        catch (UriFormatException)
        {
            return s;
        }
    }

    private static void WriteHeaders(Utf8JsonWriter w, List<string[]>? headers)
    {
        w.WriteStartArray("headers");
        foreach (var h in headers ?? [])
        {
            if (h.Length != 2) continue;
            w.WriteStartObject();
            w.WriteString("name", h[0]);
            w.WriteString("value", h[1]);
            w.WriteEndObject();
        }
        w.WriteEndArray();
    }

    private static void WriteCookies(Utf8JsonWriter w, string? cookieHeader)
    {
        w.WriteStartArray("cookies");
        foreach (var part in (cookieHeader ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var eq = part.IndexOf('=');
            w.WriteStartObject();
            w.WriteString("name", eq < 0 ? part : part[..eq]);
            w.WriteString("value", eq < 0 ? "" : part[(eq + 1)..]);
            w.WriteEndObject();
        }
        w.WriteEndArray();
    }
}
