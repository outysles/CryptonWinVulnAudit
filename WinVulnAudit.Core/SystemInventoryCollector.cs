using System.Management;
using System.ServiceProcess;
using Microsoft.Win32;

namespace WinVulnAudit.Core;

public static class SystemInventoryCollector
{
    public static SystemInventory Collect(CancellationToken ct = default)
    {
        var inv = new SystemInventory
        {
            Host = CollectHost(),
            CollectedUtc = DateTime.UtcNow,
        };
        ct.ThrowIfCancellationRequested();
        inv.Updates = CollectHotfixes();
        ct.ThrowIfCancellationRequested();
        inv.Apps = CollectApps();
        ct.ThrowIfCancellationRequested();
        inv.Services = CollectServices();
        ct.ThrowIfCancellationRequested();
        inv.Security = CollectSecurity();
        return inv;
    }

    /// <summary>Açılış için hızlı; WMI/servis taraması yok.</summary>
    public static HostInfo CollectHostQuick() => CollectHost();

    static HostInfo CollectHost()
    {
        var h = new HostInfo
        {
            ComputerName = Environment.MachineName,
            UserName = Environment.UserName,
            Architecture = Environment.Is64BitOperatingSystem ? "x64" : "x86",
        };
        try
        {
            using var os = new ManagementObjectSearcher("SELECT Caption, Version, BuildNumber, OSArchitecture FROM Win32_OperatingSystem");
            foreach (ManagementObject o in os.Get())
            {
                h.OsName = o["Caption"]?.ToString()?.Trim() ?? "";
                h.OsVersion = o["Version"]?.ToString()?.Trim() ?? "";
                h.Build = o["BuildNumber"]?.ToString()?.Trim() ?? "";
                var arch = o["OSArchitecture"]?.ToString();
                if (!string.IsNullOrWhiteSpace(arch)) h.Architecture = arch.Trim();
            }
        }
        catch { /* WMI fallback below */ }

        h.IsServer = h.OsName.Contains("Server", StringComparison.OrdinalIgnoreCase);
        h.Edition = h.OsName;

        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            if (key != null)
            {
                h.DisplayVersion = key.GetValue("DisplayVersion")?.ToString()
                    ?? key.GetValue("ReleaseId")?.ToString() ?? "";
                h.Build ??= key.GetValue("CurrentBuildNumber")?.ToString() ?? "";
                var ubr = key.GetValue("UBR");
                if (ubr != null && !string.IsNullOrEmpty(h.Build))
                    h.Build = $"{h.Build}.{ubr}";
            }
        }
        catch { /* ignore */ }

        if (string.IsNullOrWhiteSpace(h.OsName))
            h.OsName = Environment.OSVersion.VersionString;
        return h;
    }

    static List<InstalledUpdate> CollectHotfixes()
    {
        var list = new List<InstalledUpdate>();
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT HotFixID, Description, InstalledOn FROM Win32_QuickFixEngineering");
            foreach (ManagementObject o in searcher.Get())
            {
                var id = o["HotFixID"]?.ToString()?.Trim();
                if (string.IsNullOrEmpty(id)) continue;
                list.Add(new InstalledUpdate
                {
                    HotFixId = id.ToUpperInvariant(),
                    Description = o["Description"]?.ToString(),
                    InstalledOn = o["InstalledOn"]?.ToString(),
                });
            }
        }
        catch { /* ignore */ }
        return [.. list.DistinctBy(x => x.HotFixId)];
    }

    static List<InstalledApp> CollectApps()
    {
        var list = new List<InstalledApp>();
        CollectUninstallKey(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", list, wow64: false);
        CollectUninstallKey(Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", list, wow64: true);
        CollectUninstallKey(Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", list, wow64: false);
        return [.. list
            .Where(a => !string.IsNullOrWhiteSpace(a.Name))
            .GroupBy(a => (a.Name.ToLowerInvariant(), a.Version))
            .Select(g => g.First())
            .OrderBy(a => a.Name)
            .Take(800)];
    }

    static void CollectUninstallKey(RegistryKey root, string subPath, List<InstalledApp> list, bool wow64)
    {
        try
        {
            using var baseKey = root.OpenSubKey(subPath);
            if (baseKey == null) return;
            foreach (var subName in baseKey.GetSubKeyNames())
            {
                try
                {
                    using var sk = baseKey.OpenSubKey(subName);
                    if (sk == null) continue;
                    var name = sk.GetValue("DisplayName")?.ToString();
                    if (string.IsNullOrWhiteSpace(name)) continue;
                    var ver = sk.GetValue("DisplayVersion")?.ToString() ?? "";
                    var pub = sk.GetValue("Publisher")?.ToString() ?? "";
                    list.Add(new InstalledApp { Name = name.Trim(), Version = ver.Trim(), Publisher = pub.Trim() });
                }
                catch { /* skip key */ }
            }
        }
        catch { /* ignore */ }
    }

    static List<ServiceInfo> CollectServices()
    {
        var list = new List<ServiceInfo>();
        try
        {
            using var searcher = new ManagementObjectSearcher(
                "SELECT Name, DisplayName, StartMode, State, PathName, StartName FROM Win32_Service");
            foreach (ManagementObject o in searcher.Get())
            {
                list.Add(new ServiceInfo
                {
                    Name = o["Name"]?.ToString() ?? "",
                    DisplayName = o["DisplayName"]?.ToString() ?? "",
                    StartType = o["StartMode"]?.ToString() ?? "",
                    Status = o["State"]?.ToString() ?? "",
                    BinaryPath = o["PathName"]?.ToString(),
                    Account = o["StartName"]?.ToString() ?? "",
                });
            }
        }
        catch
        {
            foreach (var svc in ServiceController.GetServices())
            {
                try
                {
                    list.Add(new ServiceInfo
                    {
                        Name = svc.ServiceName,
                        DisplayName = svc.DisplayName,
                        StartType = svc.StartType.ToString(),
                        Status = svc.Status.ToString(),
                    });
                }
                catch { /* skip */ }
                finally { svc.Dispose(); }
            }
        }
        return list;
    }

    static SecurityConfig CollectSecurity()
    {
        var s = new SecurityConfig();
        try
        {
            using var pol = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
            if (pol != null)
            {
                var enable = pol.GetValue("EnableLUA");
                s.UacEnabled = enable is null || Convert.ToInt32(enable) != 0;
                s.ConsentPromptBehaviorAdmin = pol.GetValue("ConsentPromptBehaviorAdmin") is int c ? c : -1;
            }
        }
        catch { /* ignore */ }

        try
        {
            using var hkcu = Registry.CurrentUser.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer");
            using var hklm = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer");
            var a1 = hkcu?.GetValue("AlwaysInstallElevated");
            var a2 = hklm?.GetValue("AlwaysInstallElevated");
            s.AlwaysInstallElevated = (a1 is 1) && (a2 is 1);
        }
        catch { /* ignore */ }

        try
        {
            using var winlogon = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon");
            var defPwd = winlogon?.GetValue("DefaultPassword")?.ToString();
            var auto = winlogon?.GetValue("AutoAdminLogon");
            s.AutologonEnabled = auto is 1 or "1" && !string.IsNullOrEmpty(defPwd);
        }
        catch { /* ignore */ }

        try
        {
            using var lsa = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Lsa");
            var ppl = lsa?.GetValue("RunAsPPL");
            s.LsaRunAsPpl = ppl is 1;
        }
        catch { /* ignore */ }

        try
        {
            using var def = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection");
            var disabled = def?.GetValue("DisableRealtimeMonitoring");
            s.DefenderRealtime = disabled is not 1;
        }
        catch
        {
            s.DefenderRealtime = true;
        }

        var notes = new List<string>();
        if (!s.UacEnabled) notes.Add("UAC kapalı");
        if (s.AlwaysInstallElevated) notes.Add("AlwaysInstallElevated açık");
        if (s.AutologonEnabled) notes.Add("Otomatik oturum açma yapılandırılmış");
        if (!s.LsaRunAsPpl) notes.Add("LSA RunAsPPL kapalı");
        s.Notes = notes.Count == 0 ? "Temel kontroller okundu (salt okunur)." : string.Join("; ", notes);
        return s;
    }
}