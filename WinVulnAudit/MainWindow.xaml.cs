using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Navigation;
using WinVulnAudit.Core;

namespace WinVulnAudit;

public partial class MainWindow : Window
{
    readonly MainViewModel _vm = new();

    public MainWindow()
    {
        InitializeComponent();
        DataContext = _vm;
        _vm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(MainViewModel.SelectedFinding) or nameof(MainViewModel.Detail))
                RefreshLinks();
        };
    }

    async void StartScan_Click(object sender, RoutedEventArgs e) => await _vm.ScanAsync();
    async void UpdateDb_Click(object sender, RoutedEventArgs e) => await _vm.UpdateDbAsync();
    void Export_Click(object sender, RoutedEventArgs e) => _vm.ExportReport();
    void FindingsList_SelectionChanged(object sender, SelectionChangedEventArgs e) => RefreshLinks();

    void RefreshLinks()
    {
        var f = _vm.SelectedFinding;
        var adv = f?.AdvisoryUrl?.Trim() ?? "";
        var exp = f?.ExploitUrl?.Trim() ?? "";
        if (f != null && string.IsNullOrWhiteSpace(exp) && f.PublicExploit == true && f.CveId.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase))
            exp = CveLinkBuilder.ExploitDbSearch(f.CveId);

        var hasAdv = Uri.TryCreate(adv, UriKind.Absolute, out var advUri) &&
                     (advUri.Scheme == Uri.UriSchemeHttp || advUri.Scheme == Uri.UriSchemeHttps);
        var hasExp = Uri.TryCreate(exp, UriKind.Absolute, out var expUri) &&
                     (expUri.Scheme == Uri.UriSchemeHttp || expUri.Scheme == Uri.UriSchemeHttps);

        LinksPanel.Visibility = hasAdv || hasExp ? Visibility.Visible : Visibility.Collapsed;
        AdvisoryLinkBlock.Visibility = hasAdv ? Visibility.Visible : Visibility.Collapsed;
        ExploitLinkBlock.Visibility = hasExp ? Visibility.Visible : Visibility.Collapsed;
        if (hasAdv) AdvisoryLink.NavigateUri = advUri;
        if (hasExp) ExploitLink.NavigateUri = expUri;
    }

    void Link_RequestNavigate(object sender, RequestNavigateEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo(e.Uri.AbsoluteUri) { UseShellExecute = true });
        }
        catch
        {
            MessageBox.Show("Bağlantı açılamadı:\n" + e.Uri.AbsoluteUri, "WinVulnAudit",
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        e.Handled = true;
    }
}
