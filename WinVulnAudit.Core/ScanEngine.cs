namespace WinVulnAudit.Core;

public static class ScanEngine
{
    public static async Task<ScanResult> RunAsync(CveDatabase db, IProgress<string>? progress = null, CancellationToken ct = default)
    {
        progress?.Report("Sistem bilgileri okunuyor (salt okunur)…");
        var inv = await Task.Run(() => SystemInventoryCollector.Collect(ct), ct);

        progress?.Report("CVE eşlemesi yapılıyor…");
        var cveFindings = await Task.Run(() => VulnMatcher.Match(inv, db), ct);

        progress?.Report("Yerel yetki yükseltme sinyalleri…");
        var priv = await Task.Run(() => PrivEscHeuristics.Analyze(inv), ct);

        var all = cveFindings.Concat(priv)
            .OrderByDescending(f => f.Risk)
            .ThenByDescending(f => f.KnownExploited)
            .ThenByDescending(f => f.Cvss ?? 0)
            .ThenBy(f => f.CveId)
            .ToList();

        progress?.Report("Saldırı yolu anlatımları hazırlanıyor…");
        AttackPathBuilder.Enrich(all);

        return new ScanResult
        {
            Inventory = inv,
            Findings = all,
            FinishedUtc = DateTime.UtcNow,
        };
    }
}