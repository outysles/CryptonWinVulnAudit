using System.Globalization;

namespace WinVulnAudit.Core;

/// <summary>CISA KEV ve vendor İngilizce düzeltme metinlerini arayüz için Türkçeye çevirir.</summary>
public static class RemediationLocalizer
{
    static readonly (string Pattern, string Turkish)[] Exact =
    [
        ("Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.",
            "Üretici talimatlarındaki azaltımları uygulayın; azaltım yoksa ürünü kullanımdan kaldırın."),
        ("Apply mitigations per vendor instructions.",
            "Üretici talimatlarına göre azaltımları uygulayın."),
        ("Apply updates per vendor instructions.",
            "Üretici talimatlarına göre güncellemeleri yükleyin."),
        ("Update to the latest version.",
            "En son sürüme güncelleyin."),
        ("Update to the latest version",
            "En son sürüme güncelleyin."),
        ("Apply updates.",
            "Güncellemeleri yükleyin."),
        ("Install updates.",
            "Güncellemeleri yükleyin."),
        ("Vendor güncellemesi yükleyin ve danışmanı doğrulayın.",
            "Üretici güncellemesini yükleyin ve resmi danışmanı doğrulayın."),
    ];

    public static string Localize(string? text, CveRecord? cve = null, bool? knownExploited = null)
    {
        var t = (text ?? "").Trim();
        if (t.Length == 0)
            return DefaultFor(cve, knownExploited);

        if (LooksTurkish(t))
            return t;

        foreach (var (pattern, tr) in Exact)
        {
            if (string.Equals(t, pattern, StringComparison.OrdinalIgnoreCase))
                return tr;
        }

        var lower = t.ToLowerInvariant();
        if (lower.Contains("apply mitigations per vendor instructions"))
        {
            if (lower.Contains("discontinue use") || lower.Contains("unavailable"))
                return Exact[0].Turkish;
            return Exact[1].Turkish;
        }
        if (lower.Contains("apply updates per vendor") || lower.Contains("apply vendor updates"))
            return "Üretici talimatlarına göre güncellemeleri yükleyin.";
        if (lower.Contains("update as soon as possible") || lower.Contains("update immediately"))
            return "Mümkün olan en kısa sürede güncelleyin.";
        if (lower.Contains("patch") && lower.Contains("vendor"))
            return "Üretici yamasını uygulayın ve danışmanı doğrulayın.";
        if (lower.StartsWith("install ") && lower.Contains("kb"))
            return $"Microsoft güncellemesini yükleyin: {t}";

        // Kısmen İngilizce KEV metni — genel Türkçe özet
        if (ContainsEnglishRemediationCue(lower))
            return DefaultFor(cve, knownExploited ?? cve?.InKev);

        return t;
    }

    public static void LocalizeFinding(VulnFinding f)
    {
        f.Remediation = Localize(f.Remediation, knownExploited: f.KnownExploited);
        if (string.IsNullOrWhiteSpace(f.Impact) || f.Impact.Equals("Known Exploited (KEV)", StringComparison.OrdinalIgnoreCase))
            f.Impact = f.KnownExploited ? "Gerçek saldırılarda kullanıldı (KEV)" : f.Impact;
    }

    static string DefaultFor(CveRecord? cve, bool? knownExploited)
    {
        if (cve?.Kbs.Count > 0)
            return $"İlgili Microsoft güncellemelerini yükleyin: {string.Join(", ", cve.Kbs.Take(4))}.";

        var kev = knownExploited == true || cve?.InKev == true;
        if (kev)
            return "CISA KEV kaydına göre üretici azaltımlarını veya güncellemeleri hemen uygulayın; danışman bağlantısını doğrulayın.";

        var impact = (cve?.Impact ?? "").ToLowerInvariant();
        if (impact.Contains("remote") || impact.Contains("rce"))
            return "Uzaktan kod yürütme riski için üretici yamasını uygulayın ve internetten erişilebilir yüzeyi kısıtlayın.";
        if (impact.Contains("privilege"))
            return "Yetki yükseltme riski için işletim sistemi veya uygulama yamasını uygulayın.";

        return "Üretici güncellemesini veya yamasını uygulayın; resmi danışmanı doğrulayın.";
    }

    static bool LooksTurkish(string t)
    {
        foreach (var c in t)
        {
            if ("ğüşıöçĞÜŞİÖÇ".Contains(c)) return true;
        }
        var l = t.ToLower(CultureInfo.GetCultureInfo("tr-TR"));
        return l.Contains("yükle") || l.Contains("güncelle") || l.Contains("danışman") || l.Contains("microsoft güncelleme")
            || l.Contains("üretici") || l.Contains("azaltım") || l.Contains("kaldırın") || l.Contains("uygulayın");
    }

    static bool ContainsEnglishRemediationCue(string lower) =>
        lower.Contains(" apply ") || lower.StartsWith("apply ")
        || lower.Contains("vendor instruction") || lower.Contains("discontinue use")
        || lower.Contains("mitigation") || lower.Contains(" per vendor")
        || lower.Contains("update guidance") || lower.Contains("security update");
}