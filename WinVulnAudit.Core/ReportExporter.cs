using System.Text;

namespace WinVulnAudit.Core;

public static class ReportExporter
{
    public static string ExportHtml(ScanResult result)
    {
        var h = result.Inventory.Host;
        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html><html lang=\"tr\"><head><meta charset=\"utf-8\"/>");
        sb.AppendLine("<title>WinVulnAudit Raporu</title>");
        sb.AppendLine("<style>body{font:14px/1.5 Segoe UI,sans-serif;background:#0a0a0a;color:#fff;margin:24px}");
        sb.AppendLine("h1,h2{color:#fff} table{border-collapse:collapse;width:100%;margin:16px 0}");
        sb.AppendLine("th,td{border:1px solid #333;padding:8px;text-align:left;vertical-align:top}");
        sb.AppendLine("th{background:#1a1a1a}.crit{color:#ff6b6b}.high{color:#ffa94d}</style></head><body>");
        sb.AppendLine($"<h1>WinVulnAudit — Güvenlik Açığı Değerlendirmesi</h1>");
        sb.AppendLine($"<p><b>Bilgisayar:</b> {E(h.ComputerName)} · <b>OS:</b> {E(h.OsName)} · <b>Build:</b> {E(h.Build)} · {E(h.DisplayVersion)}</p>");
        sb.AppendLine($"<p><b>Tarama (UTC):</b> {result.FinishedUtc:yyyy-MM-dd HH:mm} · <b>Bulgular:</b> {result.Findings.Count}</p>");
        sb.AppendLine("<h2>Bulgular</h2><table><tr><th>ID</th><th>Risk</th><th>Ad</th><th>Güven</th><th>Neden</th><th>Çözüm</th><th>Danışman</th><th>Exploit ref.</th></tr>");
        foreach (var f in result.Findings)
        {
            var cls = f.Risk >= RiskLevel.High ? "high" : "";
            if (f.Risk == RiskLevel.Critical) cls = "crit";
            var adv = string.IsNullOrWhiteSpace(f.AdvisoryUrl) ? "—" : $"<a href=\"{E(f.AdvisoryUrl)}\">{E(f.AdvisoryUrl)}</a>";
            var exp = string.IsNullOrWhiteSpace(f.ExploitUrl) ? "—" : $"<a href=\"{E(f.ExploitUrl)}\">{E(f.ExploitUrl)}</a>";
            sb.AppendLine($"<tr class=\"{cls}\"><td>{E(f.CveId)}</td><td>{E(f.RiskText)} ({f.Cvss})</td><td>{E(f.Name)}</td>");
            sb.AppendLine($"<td>{E(f.ConfidenceText)}</td><td>{E(f.WhyAffected)}</td><td>{E(f.Remediation)}</td><td>{adv}</td><td>{exp}</td></tr>");
        }
        sb.AppendLine("</table><p><i>Salt okunur değerlendirme; exploit çalıştırılmadı. Potansiyel bulgular elle doğrulanmalıdır.</i></p></body></html>");
        return sb.ToString();
    }

    static string E(string? s) => System.Net.WebUtility.HtmlEncode(s ?? "");
}