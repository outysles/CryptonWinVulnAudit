using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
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
    string _status = "Hazır. Tarama salt okunurdur; exploit çalıştırılmaz.";
    bool _busy;
    bool _hasScan;

    public ObservableCollection<VulnFinding> Findings { get; } = [];
    public ObservableCollection<VulnFinding> PriorityFindings { get; } = [];

    public VulnFinding? SelectedFinding
    {
        get => _selected;
        set { _selected = value; OnPropertyChanged(); OnPropertyChanged(nameof(HasSelection)); }
    }

    public bool HasSelection => SelectedFinding != null;
    public bool HasScan { get => _hasScan; private set { _hasScan = value; OnPropertyChanged(); OnPropertyChanged(nameof(ShowEmpty)); } }
    public bool ShowEmpty => !HasScan;

    public string HostInfo { get => _hostInfo; set { _hostInfo = value; OnPropertyChanged(); } }
    public string Status { get => _status; set { _status = value; OnPropertyChanged(); } }

    public int CountCritical { get; private set; }
    public int CountHigh { get; private set; }
    public int CountMedium { get; private set; }
    public int CountLow { get; private set; }
    public int CountKev { get; private set; }
    public int CountTotal { get; private set; }
    public string DashboardSummary { get; private set; } = "Tarama sonrası özet burada görünür.";

    public bool Busy
    {
        get => _busy;
        set { _busy = value; OnPropertyChanged(); OnPropertyChanged(nameof(CanScan)); OnPropertyChanged(nameof(CanUpdate)); }
    }

    public bool CanScan => !Busy;
    public bool CanUpdate => !Busy;

    public MainViewModel()
    {
        try { _db = CveCacheStore.LoadOrSeed(); }
        catch { _db = CveSeedData.CreateEmbedded(); }
        RefreshHostPreview();
    }

    void RefreshHostPreview()
    {
        try
        {
            var h = SystemInventoryCollector.CollectHostQuick();
            HostInfo = $"{h.ComputerName}  ·  {h.OsName}  ·  Build {h.Build}  ·  {h.Architecture}";
        }
        catch (Exception ex)
        {
            HostInfo = Environment.MachineName + " · " + ex.Message;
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
            RefreshDashboard();
            var h = _last.Inventory.Host;
            HostInfo = $"{h.ComputerName}  ·  {h.OsName}  ·  Build {h.Build}  ·  KB {_last.Inventory.Updates.Count}  ·  Uygulama {_last.Inventory.Apps.Count}";
            HasScan = true;
            Status = $"Tamamlandı — {Findings.Count} bulgu. CVE önbelleği: {_db.UpdatedUtc.ToLocalTime():yyyy-MM-dd HH:mm}";
            SelectedFinding = PriorityFindings.FirstOrDefault() ?? Findings.FirstOrDefault();
        }
        catch (Exception ex)
        {
            Status = "Hata: " + ex.Message;
        }
        finally { Busy = false; }
    }

    void RefreshDashboard()
    {
        CountCritical = Findings.Count(f => f.Risk == RiskLevel.Critical);
        CountHigh = Findings.Count(f => f.Risk == RiskLevel.High);
        CountMedium = Findings.Count(f => f.Risk == RiskLevel.Medium);
        CountLow = Findings.Count(f => f.Risk is RiskLevel.Low or RiskLevel.Info);
        CountKev = Findings.Count(f => f.KnownExploited);
        CountTotal = Findings.Count;
        DashboardSummary = $"{CountTotal} bulgu · {CountKev} KEV · önce kritik ve yüksekleri kapatın";

        PriorityFindings.Clear();
        foreach (var f in Findings
                     .OrderByDescending(f => f.KnownExploited)
                     .ThenByDescending(f => f.Risk)
                     .ThenByDescending(f => f.Cvss ?? 0)
                     .Take(5))
            PriorityFindings.Add(f);

        OnPropertyChanged(nameof(CountCritical));
        OnPropertyChanged(nameof(CountHigh));
        OnPropertyChanged(nameof(CountMedium));
        OnPropertyChanged(nameof(CountLow));
        OnPropertyChanged(nameof(CountKev));
        OnPropertyChanged(nameof(CountTotal));
        OnPropertyChanged(nameof(DashboardSummary));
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
        catch (Exception ex) { Status = "Güncelleme hatası: " + ex.Message; }
        finally { Busy = false; }
    }

    public void ExportReport()
    {
        if (_last == null)
        {
            MessageBox.Show("Önce tarama yapın.", "Crypton WinVulnAudit", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var dlg = new SaveFileDialog
        {
            Filter = "HTML rapor|*.html",
            FileName = $"Crypton-WinVulnAudit-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmm}.html",
        };
        if (dlg.ShowDialog() != true) return;
        File.WriteAllText(dlg.FileName, ReportExporter.ExportHtml(_last));
        Status = "Rapor kaydedildi: " + dlg.FileName;
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    void OnPropertyChanged([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
