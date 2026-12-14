using System.IO;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows;
using Microsoft.Win32;
using WinVulnAudit.Core;

namespace WinVulnAudit;

public sealed class MainViewModel : INotifyPropertyChanged
{
    CveDatabase _db = new();
    ScanResult? _last;
    VulnFinding? _selected;
    string _hostInfo = "Henüz tarama yapılmadı.";
    string _status = "Hazır. Tarama salt okunurdur; sistemde değişiklik yapmaz.";
    string _detail = "Listeden bir bulgu seçin.";
    bool _busy;

    public ObservableCollection<VulnFinding> Findings { get; } = [];

    public VulnFinding? SelectedFinding
    {
        get => _selected;
        set
        {
            _selected = value;
            Detail = FormatDetail(value);
            OnPropertyChanged();
        }
    }

    public string HostInfo
    {
        get => _hostInfo;
        set { _hostInfo = value; OnPropertyChanged(); }
    }

    public string Status
    {
        get => _status;
        set { _status = value; OnPropertyChanged(); }
    }

    public string Detail
    {
        get => _detail;
        set { _detail = value; OnPropertyChanged(); }
    }

    public bool Busy
    {
        get => _busy;
        set { _busy = value; OnPropertyChanged(); OnPropertyChanged(nameof(CanScan)); OnPropertyChanged(nameof(CanUpdate)); }
    }

    public bool CanScan => !Busy;
    public bool CanUpdate => !Busy;

    public MainViewModel()
    {
        try
        {
            _db = CveCacheStore.LoadOrSeed();
        }
        catch
        {
            _db = CveSeedData.CreateEmbedded();
        }
        RefreshHostPreview();
    }

    void RefreshHostPreview()
    {
        try
        {
            var h = SystemInventoryCollector.CollectHostQuick();
            HostInfo = $"{h.ComputerName}  |  {h.OsName}  |  Build {h.Build}  |  {h.DisplayVersion}  |  {h.Architecture}";
        }
        catch (Exception ex)
        {
            HostInfo = Environment.MachineName + " | " + ex.Message;
        }
    }

    public async Task ScanAsync()
    {
        if (Busy) return;
        Busy = true;
        Status = "Tarama çalışıyor…";
        try
        {
            var progress = new Progress<string>(s => Status = s);
            _last = await ScanEngine.RunAsync(_db, progress);
            Findings.Clear();
            foreach (var f in _last.Findings) Findings.Add(f);
            var h = _last.Inventory.Host;
            HostInfo = $"{h.ComputerName}  |  {h.OsName}  |  Build {h.Build}  |  {h.DisplayVersion}  |  KB: {_last.Inventory.Updates.Count}  |  Uygulama: {_last.Inventory.Apps.Count}";
            Status = $"Tamamlandı — {Findings.Count} bulgu. CVE önbelleği: {_db.UpdatedUtc.ToLocalTime():yyyy-MM-dd HH:mm}";
            SelectedFinding = Findings.FirstOrDefault();
        }
        catch (Exception ex)
        {
            Status = "Hata: " + ex.Message;
        }
        finally
        {
            Busy = false;
        }
    }

    public async Task UpdateDbAsync()
    {
        if (Busy) return;
        Busy = true;
        Status = "CISA KEV indiriliyor…";
        try
        {
            var (db, msg) = await CveFeedUpdater.UpdateAsync();
            _db = db;
            Status = msg;
        }
        catch (Exception ex)
        {
            Status = "Güncelleme hatası: " + ex.Message;
        }
        finally
        {
            Busy = false;
        }
    }

    public void ExportReport()
    {
        if (_last == null)
        {
            MessageBox.Show("Önce tarama yapın.", "WinVulnAudit", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var dlg = new SaveFileDialog
        {
            Filter = "HTML rapor|*.html",
            FileName = $"WinVulnAudit-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmm}.html",
        };
        if (dlg.ShowDialog() != true) return;
        File.WriteAllText(dlg.FileName, ReportExporter.ExportHtml(_last));
        Status = "Rapor kaydedildi: " + dlg.FileName;
    }

    static string FormatDetail(VulnFinding? f)
    {
        if (f == null) return "Listeden bir bulgu seçin.";
        var lines = new List<string>
        {
            $"CVE / Kimlik: {f.CveId}",
            $"Ad: {f.Name}",
            $"Risk: {f.RiskText}" + (f.Cvss.HasValue ? $"  |  CVSS: {f.Cvss:0.0}" : ""),
            $"Güven düzeyi: {f.ConfidenceText}",
            $"Etki: {f.Impact}",
            $"Neden etkilenebilir: {f.WhyAffected}",
            $"Kamu exploit kaydı: {f.ExploitText}",
            $"Gerçek saldırılarda kullanım: {f.KevText}",
            $"Çözüm: {f.Remediation}",
        };
        if (f.HasAdvisoryLink)
            lines.Add($"Resmi danışman: {f.AdvisoryUrl}");
        if (f.HasExploitLink)
            lines.Add($"Kamu exploit referansı: {f.ExploitUrl}");
        else if (f.PublicExploit == true)
            lines.Add($"Kamu exploit referansı: {CveLinkBuilder.ExploitDbSearch(f.CveId)}");
        lines.Add($"Kaynak: {f.Source}");
        return string.Join("\n\n", lines);
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    void OnPropertyChanged([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}