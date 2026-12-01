using System.Globalization;
using System.Text;
using System.Windows;
using MitmproxyGui.Backend;
using MitmproxyGui.Services;

namespace MitmproxyGui.Views;

/// <summary>Edits a request (method/URL/headers/body) or a response (status/reason/headers/body).</summary>
public partial class EditMessageWindow : Window
{
    private readonly RequestDto? _request;
    private readonly ResponseDto? _response;
    private readonly HttpMessageDto _message;
    private readonly string _originalFirst;
    private readonly string _originalSecond;
    private readonly bool _bodyEditable;
    private readonly string _originalBody = "";
    private readonly Encoding _bodyEncoding;

    private EditMessageWindow(HttpMessageDto message, string caption, string okText)
    {
        InitializeComponent();
        _message = message;
        _request = message as RequestDto;
        _response = message as ResponseDto;
        Title = caption;
        CaptionText.Text = caption;
        OkButton.Content = okText;

        if (_request is not null)
        {
            FirstLabel.Text = "Method";
            SecondLabel.Text = "URL";
            _originalFirst = _request.Method;
            _originalSecond = string.IsNullOrEmpty(_request.PrettyUrl) ? _request.Url : _request.PrettyUrl;
        }
        else
        {
            FirstLabel.Text = "Status";
            SecondLabel.Text = "Reason";
            _originalFirst = _response!.StatusCode.ToString(CultureInfo.InvariantCulture);
            _originalSecond = _response.Reason ?? "";
        }
        FirstBox.Text = _originalFirst;
        SecondBox.Text = _originalSecond;
        HeadersBox.Text = HttpFormat.HeadersToText(message.Headers);

        var body = message.Body;
        var data = body?.Data ?? [];
        _bodyEncoding = HttpFormat.DetectEncoding(data, message.ContentType);
        if (body is { Data: null } || body?.Truncated == true)
        {
            _bodyEditable = false;
            BodyBox.Text = body?.Truncated == true
                ? "[The body was truncated at the size limit and cannot be edited. It is sent unchanged.]"
                : "[The body was not kept and cannot be edited]";
        }
        else if (HttpFormat.TryDecodeStrict(data, _bodyEncoding, out var text))
        {
            _bodyEditable = true;
            _originalBody = text;
            BodyBox.Text = text;
            BodyLabel.Text = $"Body ({_bodyEncoding.WebName})";
        }
        else
        {
            _bodyEditable = false;
            BodyBox.Text = $"[Binary, {data.Length:N0} bytes — cannot be edited as text. It is sent unchanged.]";
        }
        BodyBox.IsReadOnly = !_bodyEditable;
        FormatJsonButton.IsEnabled = _bodyEditable;
        Loaded += (_, _) => (_request is not null ? SecondBox : FirstBox).Focus();
    }

    public RequestEdit? RequestResult { get; private set; }
    public ResponseEdit? ResponseResult { get; private set; }

    /// <summary>Shows the dialog for a request. Returns null when cancelled.</summary>
    public static RequestEdit? EditRequest(Window owner, RequestDto request, string caption, string okText)
    {
        var w = new EditMessageWindow(request, caption, okText) { Owner = owner };
        return w.ShowDialog() == true ? w.RequestResult : null;
    }

    /// <summary>Shows the dialog for a response. Returns null when cancelled.</summary>
    public static ResponseEdit? EditResponse(Window owner, ResponseDto response, string caption, string okText)
    {
        var w = new EditMessageWindow(response, caption, okText) { Owner = owner };
        return w.ShowDialog() == true ? w.ResponseResult : null;
    }

    private void FormatJson_Click(object sender, RoutedEventArgs e)
    {
        var pretty = HttpFormat.TryPrettyJson(BodyBox.Text);
        if (pretty is null)
            ErrorText.Text = "The body is not valid JSON";
        else
        {
            BodyBox.Text = pretty;
            ErrorText.Text = "";
        }
    }

    private void Ok_Click(object sender, RoutedEventArgs e)
    {
        ErrorText.Text = "";
        if (!HttpFormat.TryParseHeaders(HeadersBox.Text, out var headers, out var headerError))
        {
            ErrorText.Text = "Headers: " + headerError;
            return;
        }
        var headersChanged = !HttpFormat.HeadersEqual(headers, _message.Headers);
        byte[]? body = null;
        if (_bodyEditable && BodyBox.Text != _originalBody)
            body = _bodyEncoding.GetBytes(BodyBox.Text);

        var first = FirstBox.Text.Trim();
        var second = SecondBox.Text.Trim();

        if (_request is not null)
        {
            if (first.Length == 0 || first.Any(char.IsWhiteSpace))
            {
                ErrorText.Text = "Invalid method";
                return;
            }
            if (!Uri.TryCreate(second, UriKind.Absolute, out var uri) || (uri.Scheme != "http" && uri.Scheme != "https"))
            {
                ErrorText.Text = "The URL must be an absolute URL starting with http:// or https://";
                return;
            }
            RequestResult = new RequestEdit
            {
                Method = first != _originalFirst ? first.ToUpperInvariant() : null,
                Url = second != _originalSecond ? second : null,
                Headers = headersChanged ? headers : null,
                Body = body,
            };
        }
        else
        {
            if (!int.TryParse(first, NumberStyles.None, CultureInfo.InvariantCulture, out var status) ||
                status is < 100 or > 999)
            {
                ErrorText.Text = "The status code must be a number from 100 to 999";
                return;
            }
            ResponseResult = new ResponseEdit
            {
                StatusCode = first != _originalFirst ? status : null,
                Reason = second != _originalSecond ? second : null,
                Headers = headersChanged ? headers : null,
                Body = body,
            };
        }
        DialogResult = true;
    }
}
