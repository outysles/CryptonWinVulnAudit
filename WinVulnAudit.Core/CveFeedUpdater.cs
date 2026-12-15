using System.Net.Http;
using System.Text.Json;

namespace WinVulnAudit.Core;

public static class CveFeedUpdater
{
    const string KevUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

    public static async Task<(CveDatabase Db, string Message)> UpdateAsync(CancellationToken ct = default)
    {
        var baseDb = CveCacheStore.LoadOrSeed();
        var byId = baseDb.Records.ToDictionary(r => r.Id, StringComparer.OrdinalIgnoreCase);

        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(90) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("CryptonWinVulnAudit/1.1 (local-security-assessment; read-only)");

        var kevCount = 0;
        try
        {
            var json = await http.GetStringAsync(KevUrl, ct);
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("vulnerabilities", out var arr))
            {
                foreach (var item in arr.EnumerateArray())
                {
                    var cve = item.TryGetProperty("cveID", out var idEl) ? idEl.GetString() : null;
                    if (string.IsNullOrWhiteSpace(cve)) continue;
                    cve = cve.Trim().ToUpperInvariant();
                    var title = item.TryGetProperty("vulnerabilityName", out var n) ? n.GetString() ?? cve : cve;
                    var desc = item.TryGetProperty("shortDescription", out var d) ? d.GetString() ?? "" : "";
                    var action = item.TryGetProperty("requiredAction", out var a) ? a.GetString() ?? "" : "";
                    var notes = item.TryGetProperty("notes", out var no) ? no.GetString() ?? "" : "";

                    if (!byId.TryGetValue(cve, out var rec))
                    {
                        rec = new CveRecord { Id = cve, Source = "CISA-KEV" };
                        byId[cve] = rec;
                    }

                    rec.InKev = true;
                    rec.HasPublicExploit = true;
                    rec.Title = string.IsNullOrWhiteSpace(rec.Title) ? title : rec.Title;
                    if (string.IsNullOrWhiteSpace(rec.Description)) rec.Description = desc;
                    if (string.IsNullOrWhiteSpace(rec.RemediationHint))
                        rec.RemediationHint = RemediationLocalizer.Localize(action, rec, knownExploited: true);
                    if (string.IsNullOrWhiteSpace(rec.AdvisoryUrl) && !string.IsNullOrWhiteSpace(notes))
                        rec.AdvisoryUrl = notes.Split(';', ',', ' ').FirstOrDefault(u => u.StartsWith("http", StringComparison.OrdinalIgnoreCase)) ?? CveLinkBuilder.CisaKevCatalog;
                    if (string.IsNullOrWhiteSpace(rec.AdvisoryUrl))
                        rec.AdvisoryUrl = CveLinkBuilder.Nvd(cve);
                    if (string.IsNullOrWhiteSpace(rec.ExploitUrl))
                        rec.ExploitUrl = CveLinkBuilder.ExploitDbSearch(cve);
                    rec.Severity = string.IsNullOrWhiteSpace(rec.Severity) ? "Kritik" : rec.Severity;
                    rec.Cvss ??= 9.0;
                    rec.Impact = string.IsNullOrWhiteSpace(rec.Impact) ? "Known Exploited (KEV)" : rec.Impact;
                    kevCount++;
                }
            }
        }
        catch (Exception ex)
        {
            return (baseDb, $"CISA KEV indirilemedi: {ex.Message}. Önbellek/gömülü katalog kullanılıyor.");
        }

        var merged = new CveDatabase
        {
            Records = [.. byId.Values.OrderBy(r => r.Id)],
            Notes = $"CISA KEV birleştirildi ({kevCount} kayıt işlendi). Tam NVD eşlemesi yerel katalog + KB/OS ürün eşlemesidir.",
            UpdatedUtc = DateTime.UtcNow,
        };
        CveCacheStore.Save(merged);
        return (merged, $"CVE önbelleği güncellendi. KEV: {kevCount} kayıt. Dosya: {CveCacheStore.CacheFilePath}");
    }
}