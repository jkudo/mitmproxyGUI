using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using MitmproxyGui.ViewModels;

namespace MitmproxyGui.Views;

/// <summary>Edits the list of URLs / hosts / patterns that are blocked.</summary>
public partial class BlockListWindow : Window
{
    private readonly MainViewModel _vm;

    public BlockListWindow(MainViewModel vm)
    {
        InitializeComponent();
        _vm = vm;
        RulesBox.Text = vm.Settings.BlockRules;
        ResponseBox.Text = vm.Settings.BlockResponse;
        RefuseConnectBox.IsChecked = vm.Settings.BlockRefuseConnect;
        if (vm.BlockListError is { } error)
            ShowStatus(error, isError: true);
        Loaded += (_, _) => AddBox.Focus();
    }

    private void ShowStatus(string text, bool isError)
    {
        StatusText.Text = text;
        StatusText.Foreground = (Brush)FindResource(isError ? "ErrorTextBrush" : "SuccessBrush");
    }

    private void AddRule()
    {
        var rule = AddBox.Text.Trim();
        if (rule.Length == 0) return;
        var text = RulesBox.Text.TrimEnd();
        RulesBox.Text = text.Length == 0 ? rule : text + Environment.NewLine + rule;
        RulesBox.ScrollToEnd();
        AddBox.Clear();
        ShowStatus("Added — click Apply or OK to activate", isError: false);
    }

    private void Add_Click(object sender, RoutedEventArgs e) => AddRule();

    private void AddBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter) return;
        AddRule();
        e.Handled = true;
    }

    /// <summary>Applies the rules; returns true when every line was valid.</summary>
    private async Task<bool> ApplyAsync()
    {
        if (AddBox.Text.Trim().Length > 0)
            AddRule();
        IsEnabled = false;
        try
        {
            // on/off stays as it is (toolbar Block toggle); this window edits the list and the answers
            var errors = await _vm.ApplyBlockListAsync(_vm.Settings.BlockEnabled, RulesBox.Text.TrimEnd(),
                ResponseBox.Text, RefuseConnectBox.IsChecked == true);
            if (errors.Count > 0)
            {
                ShowStatus("Invalid entries (everything else is active): " + string.Join("; ", errors), isError: true);
                return false;
            }
            var count = _vm.Settings.BlockRuleCount;
            ShowStatus(!_vm.IsBackendReady
                    ? $"Saved {count} rules — they apply when the backend starts"
                    : _vm.Settings.BlockEnabled
                        ? $"Blocking is active ({count} rules)"
                        : $"Saved {count} rules — blocking is off (turn it on with Block in the toolbar)",
                isError: false);
            return true;
        }
        finally
        {
            IsEnabled = true;
        }
    }

    private async void Apply_Click(object sender, RoutedEventArgs e) => await ApplyAsync();

    private async void Ok_Click(object sender, RoutedEventArgs e)
    {
        if (await ApplyAsync())
            DialogResult = true;
    }
}
