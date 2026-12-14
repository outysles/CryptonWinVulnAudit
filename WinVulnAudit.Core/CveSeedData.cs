namespace WinVulnAudit.Core;

/// <summary>Gömülü başlangıç kataloğu — çevrimdışı tarama; güncelleme ile KEV birleşir.</summary>
public static class CveSeedData
{
    public static CveDatabase CreateEmbedded()
    {
        var db = new CveDatabase
        {
            UpdatedUtc = DateTime.UtcNow,
            Notes = "Gömülü Windows / yaygın uygulama kayıtları. CVE veritabanını güncelle ile CISA KEV birleştirilir.",
        };
        db.Records.AddRange([
            Rec("CVE-2024-21412", "Windows Kerberos Security Feature Bypass",
                "Kimlik doğrulama atlama sınıfı; yamalı KB gerekir.", 8.1, "Yüksek", "Security Feature Bypass",
                ["Windows 10", "Windows 11", "Windows Server"], ["KB5035845", "KB5035853"],
                "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-21412", false),
            Rec("CVE-2023-36884", "Windows HTML yardımcısı RCE (Office benzeri zincir)",
                "Kontrolsüz belge/HTML yüzeyi; güncelleme şart.", 8.3, "Yüksek", "Remote Code Execution",
                ["Windows 10", "Windows 11"], ["KB5029351", "KB5029244"],
                "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-36884", true),
            Rec("CVE-2022-37969", "Windows Kernel elevation of privilege",
                "Yerel yetki yükseltme; kernel yaması.", 7.8, "Yüksek", "Privilege Escalation",
                ["Windows 10", "Windows 11", "Windows Server"], ["KB5017321", "KB5017318"],
                "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-37969", true),
            Rec("CVE-2021-34527", "PrintNightmare (Windows Print Spooler)",
                "Spooler servisi üzerinden yerel/uzaktan yükseltme riski.", 8.8, "Kritik", "Privilege Escalation",
                ["Windows 10", "Windows 11", "Windows Server"], ["KB5004945", "KB5004946", "KB5004950"],
                "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34527", true),
            Rec("CVE-2020-1472", "Zerologon (Netlogon)",
                "Etki alanı ortamlarında kritik; sunucu rolleri.", 10.0, "Kritik", "Privilege Escalation",
                ["Windows Server"], ["KB4571756", "KB4571694"],
                "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2020-1472", true),
            Rec("CVE-2019-0708", "BlueKeep (RDP)",
                "Eski build’lerde ön kimlik doğrulaması RDP RCE.", 9.8, "Kritik", "Remote Code Execution",
                ["Windows 10", "Windows Server 2008", "Windows 7"], ["KB4499175", "KB4499164"],
                "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2019-0708", true),
            Rec("CVE-2023-23397", "Microsoft Outlook elevation of privilege",
                "Kimlik avı / takvim yüzeyi (Outlook yüklü sistemler).", 9.8, "Kritik", "Privilege Escalation",
                ["Microsoft Outlook", "Office"], ["KB5002516"],
                "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-23397", true),
            Rec("CVE-2023-4863", "Google Chrome / libwebp (etkilenen uygulamalar)",
                "WebP istemci kütüphanesi heap overflow.", 8.8, "Yüksek", "Remote Code Execution",
                ["Google Chrome", "Microsoft Edge", "Firefox"], [],
                "https://nvd.nist.gov/vuln/detail/CVE-2023-4863", true),
            Rec("CVE-2024-3094", "XZ Utils backdoor (supply chain)",
                "Linux araç zinciri; Windows’ta WSL/ üçüncü parti araçlarda potansiyel.", 10.0, "Kritik", "Supply Chain",
                ["xz", "WSL"], [],
                "https://nvd.nist.gov/vuln/detail/CVE-2024-3094", true),
        ]);
        return db;
    }

    static CveRecord Rec(string id, string title, string desc, double cvss, string sev, string impact,
        string[] products, string[] kbs, string advisory, bool publicExploit)
    {
        var rec = new CveRecord
        {
            Id = id,
            Title = title,
            Description = desc,
            Cvss = cvss,
            Severity = sev,
            Impact = impact,
            Products = [.. products],
            Kbs = [.. kbs],
            AdvisoryUrl = advisory,
            HasPublicExploit = publicExploit,
            Source = "Embedded/MSRC-NVD",
        };
        if (publicExploit)
            rec.ExploitUrl = CveLinkBuilder.ExploitDbSearch(id);
        return rec;
    }
}
