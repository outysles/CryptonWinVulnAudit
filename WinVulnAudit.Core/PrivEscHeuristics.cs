namespace WinVulnAudit.Core;

public static class PrivEscHeuristics
{
    public static List<VulnFinding> Analyze(SystemInventory inv)
    {
        var list = new List<VulnFinding>();
        var sec = inv.Security;

        if (sec.AlwaysInstallElevated)
        {
            list.Add(Config(
                "CONFIG-ALWAYS-INSTALL-ELEVATED",
                "AlwaysInstallElevated etkin",
                RiskLevel.Critical,
                "HKCU ve HKLM AlwaysInstallElevated=1 — düşük yetkili kullanıcı MSI ile SYSTEM yetkisi alabilir.",
                "Privilege Escalation",
                "Her iki AlwaysInstallElevated değerini 0 yapın; grup ilkesi ile MSI kısıtlayın.",
                FindingConfidence.Confirmed,
                "https://learn.microsoft.com/en-us/windows/win32/msi/alwaysinstallelevated"));
        }

        if (!sec.UacEnabled)
        {
            list.Add(Config(
                "CONFIG-UAC-DISABLED",
                "UAC (Kullanıcı Hesabı Denetimi) devre dışı",
                RiskLevel.High,
                "EnableLUA=0 veya eşdeğeri — yükseltilmiş işlemler kolaylaşır.",
                "Privilege Escalation",
                "UAC’yi etkinleştirin; ConsentPromptBehaviorAdmin varsayılan/ güvenli değere alın.",
                FindingConfidence.Confirmed,
                "https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/"));
        }
        else if (sec.ConsentPromptBehaviorAdmin is 0)
        {
            list.Add(Config(
                "CONFIG-UAC-SILENT",
                "UAC yönetici onayı istemiyor (ConsentPromptBehaviorAdmin=0)",
                RiskLevel.Medium,
                "Yönetici oturumlarında UAC istemi yok; yetki yükseltme fark edilmez.",
                "Privilege Escalation",
                "ConsentPromptBehaviorAdmin değerini 5 (varsayılan istem) yapın.",
                FindingConfidence.Confirmed,
                ""));
        }

        if (sec.AutologonEnabled)
        {
            list.Add(Config(
                "CONFIG-AUTOLOGON",
                "Otomatik oturum açma (parola kayıtlı)",
                RiskLevel.High,
                "Winlogon AutoAdminLogon + DefaultPassword — fiziksel/uzak konsolda kimlik ifşası.",
                "Credential Exposure",
                "AutoAdminLogon kapatın; parolayı kayıttan kaldırın.",
                FindingConfidence.Potential,
                ""));
        }

        if (!sec.LsaRunAsPpl)
        {
            list.Add(Config(
                "CONFIG-LSA-NO-PPL",
                "LSA Protection (RunAsPPL) kapalı",
                RiskLevel.Medium,
                "LSA süreci korumasız — bellek sızdırma / credential dumping yüzeyi artar.",
                "Privilege Escalation",
                "RunAsPPL=1 ve desteklenen Windows sürümünde LSA korumasını etkinleştirin.",
                FindingConfidence.Potential,
                "https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/"));
        }

        if (!sec.DefenderRealtime)
        {
            list.Add(Config(
                "CONFIG-DEFENDER-OFF",
                "Defender gerçek zamanlı koruma kapalı",
                RiskLevel.Medium,
                "DisableRealtimeMonitoring=1 — kötü amaçlı kod tespiti zayıflar.",
                "Defense Evasion",
                "Gerçek zamanlı korumayı etkinleştirin; GPO ile kilitleyin.",
                FindingConfidence.Confirmed,
                ""));
        }

        foreach (var svc in inv.Services)
        {
            if (string.IsNullOrWhiteSpace(svc.BinaryPath)) continue;
            var path = svc.BinaryPath.Trim();
            if (path.StartsWith("\"", StringComparison.Ordinal)) continue;
            if (!path.Contains(' ')) continue;
            if (path.Contains('\\') && path.IndexOf(' ') < path.IndexOf('\\')) continue;

            var start = svc.StartType;
            var isAutoOrManual = start.Equals("Automatic", StringComparison.OrdinalIgnoreCase)
                || start.Equals("Manual", StringComparison.OrdinalIgnoreCase)
                || start.Equals("Auto", StringComparison.OrdinalIgnoreCase);
            var isSystem = svc.Account.Contains("LocalSystem", StringComparison.OrdinalIgnoreCase)
                 || svc.Account.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase)
                 || svc.Account.StartsWith("NT AUTHORITY\\SYSTEM", StringComparison.OrdinalIgnoreCase)
                 || string.IsNullOrWhiteSpace(svc.Account);

            if (isAutoOrManual && isSystem)
            {
                list.Add(Config(
                    $"CONFIG-UNQUOTED-SVC-{svc.Name}".ToUpperInvariant(),
                    $"Tırnaksız hizmet yolu: {svc.DisplayName}",
                    RiskLevel.High,
                    $"Hizmet: {svc.Name} — yol: {path}. Boşluklu unquoted path ile yanlış ikili çalıştırılabilir (yerel yetki yükseltme).",
                    "Privilege Escalation",
                    "ImagePath değerini tırnak içine alın veya boşluksuz dizine taşıyın; yolu gözden geçirin.",
                    FindingConfidence.Potential,
                    "https://attack.mitre.org/techniques/T1574/009/"));
                if (list.Count(f => f.CveId.StartsWith("CONFIG-UNQUOTED", StringComparison.Ordinal)) >= 8)
                    break;
            }
        }

        if (inv.Host.IsServer)
        {
            var spooler = inv.Services.FirstOrDefault(s =>
                s.Name.Equals("Spooler", StringComparison.OrdinalIgnoreCase)
                && s.Status.Contains("Running", StringComparison.OrdinalIgnoreCase));
            if (spooler != null)
            {
                list.Add(Config(
                    "CONFIG-SPOOLER-RUNNING",
                    "Print Spooler çalışıyor (sunucu)",
                    RiskLevel.Medium,
                    "PrintNightmare sınıfı saldırılar için yüzey; gerekmiyorsa kapatılmalı.",
                    "Privilege Escalation",
                    "Spooler’ı durdurun/devre dışı bırakın (gerekli değilse); PrintNightmare yamalarını doğrulayın.",
                    FindingConfidence.Potential,
                    "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34527"));
            }
        }

        return list;
    }

    static VulnFinding Config(string id, string name, RiskLevel risk, string why, string impact, string fix,
        FindingConfidence conf, string advisory)
    {
        return new VulnFinding
        {
            CveId = id,
            Name = name,
            Risk = risk,
            Cvss = risk switch
            {
                RiskLevel.Critical => 9.5,
                RiskLevel.High => 7.5,
                RiskLevel.Medium => 5.5,
                _ => 3.0,
            },
            WhyAffected = why,
            Impact = impact,
            Remediation = fix,
            AdvisoryUrl = advisory,
            ExploitUrl = "",
            Confidence = conf,
            Source = "Yerel yapılandırma",
            PublicExploit = false,
            KnownExploited = false,
        };
    }
}