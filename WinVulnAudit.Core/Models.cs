namespace WinVulnAudit.Core;

public enum FindingConfidence
{
    Confirmed,
    Potential,
}

public enum RiskLevel
{
    Info,
    Low,
    Medium,
    High,
    Critical,
}

public sealed class HostInfo
{
    public string ComputerName { get; set; } = "";
    public string UserName { get; set; } = "";
    public string OsName { get; set; } = "";
    public string OsVersion { get; set; } = "";
    public string Build { get; set; } = "";
    public string DisplayVersion { get; set; } = "";
    public string Architecture { get; set; } = "";
    public bool IsServer { get; set; }
    public string Edition { get; set; } = "";
}

public sealed class InstalledUpdate
{
    public string HotFixId { get; set; } = "";
    public string? Description { get; set; }
    public string? InstalledOn { get; set; }
}

public sealed class InstalledApp
{
    public string Name { get; set; } = "";
    public string Version { get; set; } = "";
    public string Publisher { get; set; } = "";
}

public sealed class ServiceInfo
{
    public string Name { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string StartType { get; set; } = "";
    public string Status { get; set; } = "";
    public string? BinaryPath { get; set; }
    public string Account { get; set; } = "";
}

public sealed class SecurityConfig
{
    public bool UacEnabled { get; set; }
    public int ConsentPromptBehaviorAdmin { get; set; }
    public bool AlwaysInstallElevated { get; set; }
    public bool AutologonEnabled { get; set; }
    public bool LsaRunAsPpl { get; set; }
    public bool DefenderRealtime { get; set; }
    public string Notes { get; set; } = "";
}

public sealed class SystemInventory
{
    public HostInfo Host { get; set; } = new();
    public List<InstalledUpdate> Updates { get; set; } = [];
    public List<InstalledApp> Apps { get; set; } = [];
    public List<ServiceInfo> Services { get; set; } = [];
    public SecurityConfig Security { get; set; } = new();
    public DateTime CollectedUtc { get; set; }
}

public sealed class CveRecord
{
    public string Id { get; set; } = "";
    public string Title { get; set; } = "";
    public string Description { get; set; } = "";
    public double? Cvss { get; set; }
    public string Severity { get; set; } = "";
    public string Impact { get; set; } = "";
    public List<string> Products { get; set; } = [];
    public List<string> Kbs { get; set; } = [];
    public bool InKev { get; set; }
    public bool? HasPublicExploit { get; set; }
    public string RemediationHint { get; set; } = "";
    public string AdvisoryUrl { get; set; } = "";
    /// <summary>Kamuya açık exploit/PoC katalog referansı (Exploit-DB arama, CISA vb.). Kod içermez.</summary>
    public string ExploitUrl { get; set; } = "";
    public string Source { get; set; } = "";
    public DateTime? PublishedUtc { get; set; }
}

/// <summary>Savunma amaçlı saldırı zinciri adımı (exploit çalıştırmaz; süreç anlatır).</summary>
public sealed class AttackStep
{
    public int Order { get; set; }
    public string Title { get; set; } = "";
    public string Description { get; set; } = "";
}

public sealed class VulnFinding
{
    public string CveId { get; set; } = "";
    public string Name { get; set; } = "";
    public RiskLevel Risk { get; set; }
    public double? Cvss { get; set; }
    public string WhyAffected { get; set; } = "";
    public bool? PublicExploit { get; set; }
    public bool KnownExploited { get; set; }
    public string Impact { get; set; } = "";
    public string Remediation { get; set; } = "";
    public string AdvisoryUrl { get; set; } = "";
    public string ExploitUrl { get; set; } = "";
    public FindingConfidence Confidence { get; set; }
    public string Source { get; set; } = "";
    /// <summary>CVE / yapılandırma / hizmet vb.</summary>
    public string Category { get; set; } = "";
    /// <summary>Tek cümlelik kötüye kullanım özeti.</summary>
    public string AbuseSummary { get; set; } = "";
    /// <summary>Saldırganın izleyebileceği yüksek seviye süreç adımları (PoC/kod yok).</summary>
    public List<AttackStep> AttackSteps { get; set; } = [];
    /// <summary>Düzeltmenin nerede yapılacağı (GUI / PowerShell / GPO).</summary>
    public string RemediationWhere { get; set; } = "";

    public string RiskText => Risk switch
    {
        RiskLevel.Critical => "Kritik",
        RiskLevel.High => "Yüksek",
        RiskLevel.Medium => "Orta",
        RiskLevel.Low => "Düşük",
        _ => "Bilgi",
    };

    public string ConfidenceText => Confidence == FindingConfidence.Confirmed ? "Doğrulandı" : "Potansiyel";
    public string ExploitText => PublicExploit == true ? "Evet (kamu kaydı / KEV)" : PublicExploit == false ? "Bilinen kayıt yok" : "Bilinmiyor";
    public string KevText => KnownExploited ? "Evet (CISA KEV)" : "Hayır / bilinmiyor";
    public bool HasExploitLink => !string.IsNullOrWhiteSpace(ExploitUrl);
    public bool HasAdvisoryLink => !string.IsNullOrWhiteSpace(AdvisoryUrl);
    public bool HasAttackSteps => AttackSteps.Count > 0;
}

public static class CveLinkBuilder
{
    public static string Nvd(string cveId) =>
        $"https://nvd.nist.gov/vuln/detail/{Normalize(cveId)}";

    public static string ExploitDbSearch(string cveId) =>
        $"https://www.exploit-db.com/search?cve={Uri.EscapeDataString(Normalize(cveId))}";

    public static string CisaKevCatalog =>
        "https://www.cisa.gov/known-exploited-vulnerabilities-catalog";

    public static string ResolveExploitUrl(CveRecord cve)
    {
        if (!string.IsNullOrWhiteSpace(cve.ExploitUrl)) return cve.ExploitUrl.Trim();
        if (cve.InKev || cve.HasPublicExploit == true)
            return ExploitDbSearch(cve.Id);
        return "";
    }

    public static string ResolveAdvisoryUrl(CveRecord cve)
    {
        if (!string.IsNullOrWhiteSpace(cve.AdvisoryUrl)) return cve.AdvisoryUrl.Trim();
        if (cve.Id.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase))
            return Nvd(cve.Id);
        return cve.InKev ? CisaKevCatalog : "";
    }

    static string Normalize(string id) => (id ?? "").Trim().ToUpperInvariant();
}

public sealed class CveDatabase
{
    public DateTime UpdatedUtc { get; set; }
    public List<CveRecord> Records { get; set; } = [];
    public string Notes { get; set; } = "";
}

public sealed class ScanResult
{
    public SystemInventory Inventory { get; set; } = new();
    public List<VulnFinding> Findings { get; set; } = [];
    public DateTime FinishedUtc { get; set; }
}
