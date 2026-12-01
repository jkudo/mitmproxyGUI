using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media.Imaging;
using Microsoft.Win32;
using MitmproxyGui.Backend;
using MitmproxyGui.Services;

namespace MitmproxyGui.Views;

/// <summary>Shows a message body as text, pretty JSON, hex dump or image.</summary>
public partial class BodyView : UserControl
{
    private const int MaxTextChars = 4 * 1024 * 1024;
    private const int MaxHexBytes = 512 * 1024;

    public static readonly DependencyProperty BodyProperty = DependencyProperty.Register(
        nameof(Body), typeof(BodyDto), typeof(BodyView), new PropertyMetadata(null, (d, _) => ((BodyView)d).Render()));

    public static readonly DependencyProperty ContentTypeProperty = DependencyProperty.Register(
        nameof(ContentType), typeof(string), typeof(BodyView), new PropertyMetadata("", (d, _) => ((BodyView)d).Render()));

    public static readonly DependencyProperty PlaceholderProperty = DependencyProperty.Register(
        nameof(Placeholder), typeof(string), typeof(BodyView), new PropertyMetadata("(no body)"));

    private bool _showingImage;

    public BodyView()
    {
        InitializeComponent();
        Render();
    }

    public BodyDto? Body
    {
        get => (BodyDto?)GetValue(BodyProperty);
        set => SetValue(BodyProperty, value);
    }

    public string? ContentType
    {
        get => (string?)GetValue(ContentTypeProperty);
        set => SetValue(ContentTypeProperty, value);
    }

    public string Placeholder
    {
        get => (string)GetValue(PlaceholderProperty);
        set => SetValue(PlaceholderProperty, value);
    }

    private string SelectedMode => (ModeBox?.SelectedItem as ComboBoxItem)?.Tag as string ?? "auto";

    private void Mode_Changed(object sender, SelectionChangedEventArgs e) => Render();

    private void Wrap_Changed(object sender, RoutedEventArgs e) =>
        TextView.TextWrapping = WrapBox.IsChecked == true ? TextWrapping.Wrap : TextWrapping.NoWrap;

    private void Render()
    {
        if (TextView is null) return; // during InitializeComponent

        var body = Body;
        var data = body?.Data;
        if (body is null)
        {
            ShowPlaceholder(Placeholder);
            InfoText.Text = "";
            return;
        }
        if (data is null)
        {
            ShowPlaceholder("(body not kept — it was streamed)");
            InfoText.Text = "";
            return;
        }

        var mediaType = HttpFormat.MediaType(ContentType);
        var info = HttpFormat.FormatSize(body.Size ?? data.Length);
        if (body.RawSize is { } raw && raw != body.Size)
            info += $" ({HttpFormat.FormatSize(raw)} on the wire)";
        if (mediaType.Length > 0)
            info += "   " + mediaType;
        if (body.Truncated)
            info += $"   ⚠ only the first {HttpFormat.FormatSize(data.Length)} captured";
        InfoText.Text = info;
        InfoText.ToolTip = info;

        if (data.Length == 0)
        {
            ShowPlaceholder(Placeholder);
            return;
        }

        var mode = SelectedMode;
        if (mode == "auto")
            mode = DetectMode(data, mediaType);

        switch (mode)
        {
            case "image":
                if (TryShowImage(data)) return;
                ShowText(HttpFormat.HexDump(data, MaxHexBytes));
                break;
            case "json":
            {
                var text = HttpFormat.DecodeText(data, ContentType);
                ShowText(HttpFormat.TryPrettyJson(text) ?? text);
                break;
            }
            case "text":
                ShowText(HttpFormat.DecodeText(data, ContentType));
                break;
            default:
                ShowText(HttpFormat.HexDump(data, MaxHexBytes));
                break;
        }
    }

    private string DetectMode(byte[] data, string mediaType)
    {
        if (HttpFormat.IsImageMediaType(mediaType)) return "image";
        var declaredCharset = HttpFormat.CharsetEncoding(ContentType) is not null;
        var looksText = declaredCharset || HttpFormat.LooksLikeText(data);
        if (!looksText) return "hex";
        if (HttpFormat.IsJsonMediaType(mediaType)) return "json";
        var first = Array.FindIndex(data, b => b is not ((byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n'));
        if (first >= 0 && data[first] is (byte)'{' or (byte)'[' && !mediaType.Contains("html")) return "json";
        return "text";
    }

    private void ShowText(string text)
    {
        if (text.Length > MaxTextChars)
            text = text[..MaxTextChars] + "\n\n[... truncated for display]";
        TextView.Text = text;
        TextView.ScrollToHome();
        TextView.Visibility = Visibility.Visible;
        ImageView.Visibility = Visibility.Collapsed;
        PlaceholderText.Visibility = Visibility.Collapsed;
        ImageControl.Source = null;
        _showingImage = false;
    }

    private bool TryShowImage(byte[] data)
    {
        try
        {
            var image = new BitmapImage();
            using (var ms = new MemoryStream(data))
            {
                image.BeginInit();
                image.CacheOption = BitmapCacheOption.OnLoad;
                image.StreamSource = ms;
                image.EndInit();
            }
            image.Freeze();
            ImageControl.Source = image;
            InfoText.Text += $"   {image.PixelWidth}×{image.PixelHeight}";
        }
        catch (Exception)
        {
            return false;
        }
        TextView.Text = "";
        TextView.Visibility = Visibility.Collapsed;
        ImageView.Visibility = Visibility.Visible;
        PlaceholderText.Visibility = Visibility.Collapsed;
        _showingImage = true;
        return true;
    }

    private void ShowPlaceholder(string text)
    {
        PlaceholderText.Text = text;
        PlaceholderText.Visibility = Visibility.Visible;
        TextView.Text = "";
        TextView.Visibility = Visibility.Collapsed;
        ImageView.Visibility = Visibility.Collapsed;
        ImageControl.Source = null;
        _showingImage = false;
    }

    private void Copy_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (_showingImage && ImageControl.Source is BitmapSource bmp)
                Clipboard.SetImage(bmp);
            else if (!string.IsNullOrEmpty(TextView.SelectedText))
                Clipboard.SetText(TextView.SelectedText);
            else if (!string.IsNullOrEmpty(TextView.Text))
                Clipboard.SetText(TextView.Text);
        }
        catch (System.Runtime.InteropServices.COMException)
        {
            // clipboard busy
        }
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        if (Body?.Data is not { } data) return;
        var dialog = new SaveFileDialog
        {
            Title = "Save Body",
            FileName = "body" + GuessExtension(HttpFormat.MediaType(ContentType)),
            Filter = "All files (*.*)|*.*",
        };
        if (dialog.ShowDialog(Window.GetWindow(this)) != true) return;
        try
        {
            File.WriteAllBytes(dialog.FileName, data);
            if (Body.Truncated)
            {
                MessageBox.Show(Window.GetWindow(this)!,
                    "The body was truncated at the size limit, so only the first part was saved.\nYou can change the limit in Settings.",
                    "Save", MessageBoxButton.OK, MessageBoxImage.Information);
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show(Window.GetWindow(this)!, ex.Message, "Save failed", MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
    }

    private static string GuessExtension(string mediaType) => mediaType switch
    {
        "application/json" => ".json",
        "text/html" => ".html",
        "text/plain" => ".txt",
        "text/css" => ".css",
        "text/javascript" or "application/javascript" => ".js",
        "application/xml" or "text/xml" => ".xml",
        "image/png" => ".png",
        "image/jpeg" => ".jpg",
        "image/gif" => ".gif",
        "image/webp" => ".webp",
        "image/svg+xml" => ".svg",
        "application/pdf" => ".pdf",
        _ => ".bin",
    };
}
