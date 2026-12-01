using System.Text;
using System.Windows;
using System.Windows.Threading;
using MitmproxyGui.Services;
using MitmproxyGui.ViewModels;

namespace MitmproxyGui;

public partial class App : Application
{
    private MainViewModel? _viewModel;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        // Shift_JIS, EUC-JP, ... for body decoding
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);

        var settings = AppSettings.Load();
        ApplyTheme(settings.Theme);

        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += (_, _) => _viewModel?.EmergencyShutdown();
        TaskScheduler.UnobservedTaskException += (_, args) => args.SetObserved();

        _viewModel = new MainViewModel(settings);
        var window = new MainWindow(_viewModel);
        MainWindow = window;
        window.Show();
    }

    public static void ApplyTheme(string theme)
    {
        Current.ThemeMode = theme switch
        {
            "Light" => ThemeMode.Light,
            "Dark" => ThemeMode.Dark,
            _ => ThemeMode.System,
        };
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        _viewModel?.AppendLog("Unexpected error: " + e.Exception);
        MessageBox.Show(e.Exception.Message, "Unexpected Error", MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }
}
