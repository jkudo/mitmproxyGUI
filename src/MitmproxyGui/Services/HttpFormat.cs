using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Unicode;
using MitmproxyGui.Backend;

namespace MitmproxyGui.Services;

/// <summary>Formatting helpers for HTTP messages and bodies.</summary>
public static class HttpFormat
{
    private static readonly UTF8Encoding Utf8NoBom = new(false);

    public static string FormatSize(long? bytes)
    {
        if (bytes is null) return "";
        double b = bytes.Value;
        if (b < 1024) return b.ToString("0", CultureInfo.InvariantCulture) + " B";
        if (b < 1024 * 1024) return (b / 1024).ToString("0.#", CultureInfo.InvariantCulture) + " KB";
        if (b < 1024L * 1024 * 1024) return (b / 1024 / 1024).ToString("0.##", CultureInfo.InvariantCulture) + " MB";
        return (b / 1024 / 1024 / 1024).ToString("0.##", CultureInfo.InvariantCulture) + " GB";
    }

    public static DateTime FromUnix(double ts) =>
        DateTimeOffset.FromUnixTimeMilliseconds((long)Math.Round(ts * 1000)).LocalDateTime;

    public static string FormatTimestamp(double? ts) =>
        ts is null ? "-" : FromUnix(ts.Value).ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture);

    /// <summary>"text/html; charset=utf-8" -> "text/html".</summary>
    public static string MediaType(string? contentType)
    {
        if (string.IsNullOrWhiteSpace(contentType)) return "";
        var i = contentType.IndexOf(';');
        return (i >= 0 ? contentType[..i] : contentType).Trim().ToLowerInvariant();
    }

    public static Encoding? CharsetEncoding(string? contentType)
    {
        if (string.IsNullOrEmpty(contentType)) return null;
        foreach (var part in contentType.Split(';'))
        {
            var kv = part.Trim();
            if (!kv.StartsWith("charset=", StringComparison.OrdinalIgnoreCase)) continue;
            var name = kv["charset=".Length..].Trim().Trim('"', '\'');
            try
            {
                return Encoding.GetEncoding(name);
            }
            catch (ArgumentException)
            {
                return null;
            }
        }
        return null;
    }

    public static bool IsTextMediaType(string mediaType) =>
        mediaType.StartsWith("text/", StringComparison.Ordinal)
        || mediaType.Contains("json", StringComparison.Ordinal)
        || mediaType.Contains("xml", StringComparison.Ordinal)
        || mediaType.Contains("javascript", StringComparison.Ordinal)
        || mediaType.Contains("ecmascript", StringComparison.Ordinal)
        || mediaType.Contains("yaml", StringComparison.Ordinal)
        || mediaType.Contains("graphql", StringComparison.Ordinal)
        || mediaType is "application/x-www-form-urlencoded" or "application/csp-report" or "image/svg+xml";

    public static bool IsJsonMediaType(string mediaType) => mediaType.Contains("json", StringComparison.Ordinal);

    public static bool IsImageMediaType(string mediaType) =>
        mediaType.StartsWith("image/", StringComparison.Ordinal) && mediaType != "image/svg+xml";

    /// <summary>Heuristic: does the data look like (UTF-8 / ASCII) text?</summary>
    public static bool LooksLikeText(byte[] data)
    {
        if (data.Length == 0) return true;
        var sample = data.AsSpan(0, Math.Min(data.Length, 8192));
        var control = 0;
        foreach (var b in sample)
        {
            if (b == 0) return false;
            if (b < 0x20 && b is not (byte)'\t' and not (byte)'\n' and not (byte)'\r' and not 0x0c and not 0x1b)
                control++;
        }
        if (control > sample.Length / 20) return false;
        for (var cut = 0; cut <= 3 && cut < sample.Length; cut++)
        {
            if (Utf8.IsValid(sample[..^cut]))
                return true;
        }
        // could still be a legacy encoding (e.g. Shift_JIS) with a declared charset
        return false;
    }

    public static Encoding DetectEncoding(byte[] data, string? contentType)
    {
        if (CharsetEncoding(contentType) is { } enc) return enc;
        if (data.Length >= 2 && data[0] == 0xFF && data[1] == 0xFE) return Encoding.Unicode;
        if (data.Length >= 2 && data[0] == 0xFE && data[1] == 0xFF) return Encoding.BigEndianUnicode;
        return Utf8NoBom;
    }

    public static string DecodeText(byte[] data, string? contentType)
    {
        var enc = DetectEncoding(data, contentType);
        var text = enc.GetString(data);
        return text.Length > 0 && text[0] == '﻿' ? text[1..] : text;
    }

    /// <summary>Decodes without loss; fails for binary or invalid data.</summary>
    public static bool TryDecodeStrict(byte[] data, Encoding encoding, out string text)
    {
        try
        {
            var strict = Encoding.GetEncoding(encoding.CodePage, EncoderFallback.ExceptionFallback,
                DecoderFallback.ExceptionFallback);
            text = strict.GetString(data);
            if (text.Contains('\0'))
            {
                text = "";
                return false;
            }
            return true;
        }
        catch (Exception ex) when (ex is DecoderFallbackException or ArgumentException or NotSupportedException)
        {
            text = "";
            return false;
        }
    }

    public static string? TryPrettyJson(string text)
    {
        var trimmed = text.TrimStart();
        if (trimmed.Length == 0 || (trimmed[0] != '{' && trimmed[0] != '[')) return null;
        try
        {
            using var doc = JsonDocument.Parse(text, new JsonDocumentOptions
            {
                AllowTrailingCommas = true,
                CommentHandling = JsonCommentHandling.Skip,
                MaxDepth = 256,
            });
            using var ms = new MemoryStream();
            using (var writer = new Utf8JsonWriter(ms, new JsonWriterOptions
                   {
                       Indented = true,
                       // display only: keep non-ASCII and HTML characters readable
                       Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
                       SkipValidation = true,
                   }))
            {
                doc.WriteTo(writer);
            }
            return Encoding.UTF8.GetString(ms.ToArray());
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public static string HexDump(byte[] data, int maxBytes)
    {
        var length = Math.Min(data.Length, maxBytes);
        var sb = new StringBuilder(length / 16 * 80 + 100);
        for (var offset = 0; offset < length; offset += 16)
        {
            sb.Append(offset.ToString("x8", CultureInfo.InvariantCulture)).Append("  ");
            for (var i = 0; i < 16; i++)
            {
                if (offset + i < length)
                    sb.Append(data[offset + i].ToString("x2", CultureInfo.InvariantCulture)).Append(' ');
                else
                    sb.Append("   ");
                if (i == 7) sb.Append(' ');
            }
            sb.Append(" |");
            for (var i = 0; i < 16 && offset + i < length; i++)
            {
                var b = data[offset + i];
                sb.Append(b is >= 0x20 and < 0x7f ? (char)b : '.');
            }
            sb.Append("|\n");
        }
        if (data.Length > length)
            sb.Append($"\n... {data.Length - length:N0} more bytes omitted");
        return sb.ToString();
    }

    public static string HeadersToText(IEnumerable<string[]>? headers)
    {
        var sb = new StringBuilder();
        if (headers is null) return "";
        foreach (var h in headers)
        {
            if (h.Length == 2)
                sb.Append(h[0]).Append(": ").Append(h[1]).Append("\r\n");
        }
        return sb.ToString();
    }

    /// <summary>Parses "Name: value" lines. Returns false with an error message on bad input.</summary>
    public static bool TryParseHeaders(string text, out List<string[]> headers, out string? error)
    {
        headers = [];
        error = null;
        var lineNo = 0;
        foreach (var rawLine in text.Replace("\r\n", "\n").Split('\n'))
        {
            lineNo++;
            var line = rawLine.TrimEnd();
            if (line.Length == 0) continue;
            var colon = line.IndexOf(':', 1); // allow leading ':' of pseudo headers
            if (colon <= 0)
            {
                error = $"line {lineNo}: expected \"Name: value\"";
                return false;
            }
            var name = line[..colon].Trim();
            if (name.Length == 0 || name.Any(char.IsWhiteSpace))
            {
                error = $"line {lineNo}: invalid header name";
                return false;
            }
            headers.Add([name, line[(colon + 1)..].Trim()]);
        }
        return true;
    }

    public static bool HeadersEqual(List<string[]>? a, List<string[]>? b)
    {
        a ??= [];
        b ??= [];
        if (a.Count != b.Count) return false;
        for (var i = 0; i < a.Count; i++)
        {
            if (a[i].Length != 2 || b[i].Length != 2) return false;
            if (a[i][0] != b[i][0] || a[i][1] != b[i][1]) return false;
        }
        return true;
    }

    private static string BodyAsText(HttpMessageDto message)
    {
        var data = message.Body?.Data;
        if (data is null || data.Length == 0) return "";
        if (!LooksLikeText(data) && CharsetEncoding(message.ContentType) is null)
            return $"[binary, {data.Length:N0} bytes]";
        var text = DecodeText(data, message.ContentType);
        return message.Body!.Truncated ? text + "\n[... truncated]" : text;
    }

    public static string RawRequest(RequestDto r)
    {
        var sb = new StringBuilder();
        sb.Append(r.Method).Append(' ').Append(r.Path).Append(' ').Append(r.HttpVersion ?? "HTTP/1.1").Append("\r\n");
        sb.Append(HeadersToText(r.Headers)).Append("\r\n");
        sb.Append(BodyAsText(r));
        return sb.ToString();
    }

    public static string RawResponse(ResponseDto r)
    {
        var sb = new StringBuilder();
        sb.Append(r.HttpVersion ?? "HTTP/1.1").Append(' ').Append(r.StatusCode);
        if (!string.IsNullOrEmpty(r.Reason)) sb.Append(' ').Append(r.Reason);
        sb.Append("\r\n").Append(HeadersToText(r.Headers)).Append("\r\n");
        sb.Append(BodyAsText(r));
        return sb.ToString();
    }

    /// <summary>Builds a curl command line (POSIX shell quoting).</summary>
    public static string ToCurl(RequestDto r)
    {
        static string Q(string s) => "'" + s.Replace("'", "'\\''") + "'";

        var sb = new StringBuilder("curl");
        var data = r.Body?.Data;
        var hasBody = data is { Length: > 0 };
        if (r.Method != "GET" || hasBody)
            sb.Append(" -X ").Append(r.Method);
        sb.Append(' ').Append(Q(string.IsNullOrEmpty(r.PrettyUrl) ? r.Url : r.PrettyUrl));
        var compressed = false;
        foreach (var h in r.Headers ?? [])
        {
            if (h.Length != 2) continue;
            var name = h[0].ToLowerInvariant();
            if (name is "content-length" or "host" || name.StartsWith(':')) continue;
            if (name == "accept-encoding") compressed = true;
            sb.Append(" \\\n  -H ").Append(Q($"{h[0]}: {h[1]}"));
        }
        if (compressed) sb.Append(" \\\n  --compressed");
        if (hasBody)
        {
            if (LooksLikeText(data!))
                sb.Append(" \\\n  --data-raw ").Append(Q(DecodeText(data!, r.ContentType)));
            else
                sb.Append(" \\\n  --data-binary @body.bin");
        }
        return sb.ToString();
    }

    /// <summary>Splits a command line into arguments (Windows-style double quotes).</summary>
    public static List<string> SplitArgs(string commandLine)
    {
        var args = new List<string>();
        var current = new StringBuilder();
        var inQuotes = false;
        var hasToken = false;
        for (var i = 0; i < commandLine.Length; i++)
        {
            var c = commandLine[i];
            if (c == '\\' && i + 1 < commandLine.Length && commandLine[i + 1] == '"')
            {
                current.Append('"');
                hasToken = true;
                i++;
            }
            else if (c == '"')
            {
                inQuotes = !inQuotes;
                hasToken = true;
            }
            else if (char.IsWhiteSpace(c) && !inQuotes)
            {
                if (hasToken)
                {
                    args.Add(current.ToString());
                    current.Clear();
                    hasToken = false;
                }
            }
            else
            {
                current.Append(c);
                hasToken = true;
            }
        }
        if (hasToken) args.Add(current.ToString());
        return args;
    }

    public static string QuoteArg(string arg) =>
        arg.Length > 0 && !arg.Any(c => char.IsWhiteSpace(c) || c == '"') ? arg : "\"" + arg.Replace("\"", "\\\"") + "\"";
}
