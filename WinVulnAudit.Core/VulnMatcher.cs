namespace WinVulnAudit.Core;

public static class VulnMatcher
{
    public static List<VulnFinding> Match(SystemInventory inv, CveDatabase db)
    {
        var findings = new List<VulnFinding>();
        var installedKbs = inv.Updates.Select(u => u.HotFixId.ToUpperInvariant()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var osBlob = $"{inv.Host.OsName} {inv.Host.DisplayVersion} {inv.Host.Build}".ToLowerInvariant();
        var buildNum = ParseBuild(inv.Host.Build);

        foreach (var cve in db.Records)
        {
            if (cve.Kbs.Count > 0)
            {
                var missing = cve.Kbs.Where(kb => !installedKbs.Contains(kb.ToUpperInvariant())).ToList();
                if (missing.Count == 0) continue;

                if (!ProductMatchesOs(cve, osBlob, inv.Host.IsServer)) continue;

                var allMissing = missing.Count == cve.Kbs.Count;
                var confidence = allMissing && buildLooksAffected(cve, buildNum)
                    ? FindingConfidence.Potential
                    : FindingConfidence.Potential;

                // Herhangi bir KB eksikse ve OS eşleşiyorsa raporla
                findings.Add(ToFinding(cve,
                    $"Yüklü güncelleme listesinde {string.Join(", ", missing.Take(5))} bulunamadı. OS: {inv.Host.OsName} build {inv.Host.Build}.",
                    $"İlgili Microsoft güncellemelerini yükleyin: {string.Join(", ", missing.Take(4))}. Resmi danışman: {cve.AdvisoryUrl}",
                    confidence));
                continue;
            }

            if (cve.Products.Count > 0 && AppOrOsMatch(cve, inv, osBlob))
            {
                findings.Add(ToFinding(cve,
                    $"Sistemde eşleşen ürün/OS yüzeyi: {string.Join(", ", cve.Products.Take(4))}. Sürüm doğrulaması otomatik kesinleştirilemedi.",
                    RemediationLocalizer.Localize(string.IsNullOrWhiteSpace(cve.RemediationHint) ? null : cve.RemediationHint, cve),
                    FindingConfidence.Potential));
            }
        }

        return Dedupe(findings);
    }

    static bool ProductMatchesOs(CveRecord cve, string osBlob, bool isServer)
    {
        var win = cve.Products.Any(p => p.Contains("Windows", StringComparison.OrdinalIgnoreCase));
        if (!win) return true;
        if (isServer)
            return cve.Products.Any(p => p.Contains("Server", StringComparison.OrdinalIgnoreCase) || p.Contains("Windows", StringComparison.OrdinalIgnoreCase));
        return cve.Products.Any(p => p.Contains("Windows 10", StringComparison.OrdinalIgnoreCase)
            || p.Contains("Windows 11", StringComparison.OrdinalIgnoreCase)
            || p.Contains("Windows", StringComparison.OrdinalIgnoreCase));
    }

    static bool AppOrOsMatch(CveRecord cve, SystemInventory inv, string osBlob)
    {
        foreach (var p in cve.Products)
        {
            if (p.Contains("Windows", StringComparison.OrdinalIgnoreCase))
            {
                if (osBlob.Contains("windows", StringComparison.Ordinal)) return true;
            }
            var appHit = inv.Apps.Any(a =>
                a.Name.Contains(p, StringComparison.OrdinalIgnoreCase)
                || (!string.IsNullOrWhiteSpace(a.Publisher) && a.Publisher.Contains(p, StringComparison.OrdinalIgnoreCase)));
            if (appHit) return true;
        }
        return false;
    }

    static bool buildLooksAffected(CveRecord cve, int build) => build > 0 || cve.Kbs.Count > 0;

    static int ParseBuild(string build)
    {
        var part = build.Split('.', ' ')[0];
        return int.TryParse(part, out var n) ? n : 0;
    }

    static VulnFinding ToFinding(CveRecord cve, string why, string fix, FindingConfidence confidence)
    {
        var publicExploit = cve.HasPublicExploit ?? (cve.InKev ? true : null);
        return new VulnFinding
        {
            CveId = cve.Id,
            Name = cve.Title,
            Risk = MapRisk(cve),
            Cvss = cve.Cvss,
            WhyAffected = why,
            PublicExploit = publicExploit,
            KnownExploited = cve.InKev,
            Impact = cve.Impact,
            Remediation = RemediationLocalizer.Localize(fix, cve),
            AdvisoryUrl = CveLinkBuilder.ResolveAdvisoryUrl(cve),
            ExploitUrl = CveLinkBuilder.ResolveExploitUrl(cve),
            Confidence = confidence,
            Source = cve.Source,
            Category = cve.InKev ? "CISA KEV" : "CVE / yama",
        };
    }

    static RiskLevel MapRisk(CveRecord cve)
    {
        if (cve.InKev) return RiskLevel.Critical;
        var s = cve.Severity.ToLowerInvariant();
        if (s.Contains("kritik") || s.Contains("critical")) return RiskLevel.Critical;
        if (cve.Cvss >= 9) return RiskLevel.Critical;
        if (cve.Cvss >= 7) return RiskLevel.High;
        if (cve.Cvss >= 4) return RiskLevel.Medium;
        if (cve.Cvss > 0) return RiskLevel.Low;
        return RiskLevel.Medium;
    }

    static List<VulnFinding> Dedupe(List<VulnFinding> list) =>
        [.. list.GroupBy(f => f.CveId, StringComparer.OrdinalIgnoreCase).Select(g => g.First())
            .OrderByDescending(f => f.Risk).ThenByDescending(f => f.Cvss ?? 0)];
}