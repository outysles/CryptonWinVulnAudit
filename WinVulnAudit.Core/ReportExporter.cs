using System.Text;

namespace WinVulnAudit.Core;

public static class ReportExporter
{
    public static string ExportHtml(ScanResult result)
    {
        var h = result.Inventory.Host;
        var crit = result.Findings.Count(f => f.Risk == RiskLevel.Critical);
        var high = result.Findings.Count(f => f.Risk == RiskLevel.High);
        var med = result.Findings.Count(f => f.Risk == RiskLevel.Medium);
        var kev = result.Findings.Count(f => f.KnownExploited);

        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html><html lang=\"tr\"><head><meta charset=\"utf-8\"/>");
        sb.AppendLine("<title>Crypton WinVulnAudit Raporu</title>");
        sb.AppendLine("<style>body{font:14px/1.5 Segoe UI,sans-serif;background:#121315;color:#e6e8ec;margin:24px}");
        sb.AppendLine("h1,h2{color:#e6e8ec} a{color:#a6ff00} table{border-collapse:collapse;width:100%;margin:16px 0}");
        sb.AppendLine("th,td{border:1px solid #30333a;padding:8px;text-align:left;vertical-align:top}");
        sb.AppendLine("th{background:#1a1b1e}.crit{color:#ff6b5e}.high{color:#ffc04d}");
        sb.AppendLine(".card{background:#222428;border:1px solid #30333a;border-radius:6px;padding:12px;margin:8px 0}");
        sb.AppendLine(".step{margin:6px 0 6px 12px;padding-left:10px;border-left:3px solid #a6ff00}</style></head><body>");
        sb.AppendLine("<h1>Crypton WinVulnAudit</h1>");
        sb.AppendLine($"<p><b>Bilgisayar:</b> {E(h.ComputerName)} · <b>OS:</b> {E(h.OsName)} · <b>Build:</b> {E(h.Build)}</p>");
        sb.AppendLine($"<p><b>Tarama (UTC):</b> {result.FinishedUtc:yyyy-MM-dd HH:mm} · Kritik {crit} · Yüksek {high} · Orta {med} · KEV {kev}</p>");

        sb.AppendLine("<h2>Önce bunları düzelt</h2>");
        foreach (var f in result.Findings.OrderByDescending(x => x.KnownExploited).ThenByDescending(x => x.Risk).Take(5))
        {
            sb.AppendLine($"<div class=\"card\"><b>{E(f.CveId)}</b> — {E(f.Name)} · {E(f.RiskText)}");
            sb.AppendLine($"<div>{E(f.AbuseSummary)}</div></div>");
        }

        sb.AppendLine("<h2>Tüm bulgular</h2>");
        foreach (var f in result.Findings)
        {
            var cls = f.Risk == RiskLevel.Critical ? "crit" : f.Risk >= RiskLevel.High ? "high" : "";
            sb.AppendLine($"<div class=\"card {cls}\">");
            sb.AppendLine($"<h3>{E(f.CveId)} — {E(f.Name)}</h3>");
            sb.AppendLine($"<p><b>Risk:</b> {E(f.RiskText)} · <b>KEV:</b> {E(f.KevText)} · <b>Güven:</b> {E(f.ConfidenceText)}</p>");
            sb.AppendLine($"<p><b>Neden risk?</b> {E(f.WhyAffected)}</p>");
            sb.AppendLine($"<p><b>Nasıl kötüye kullanılabilir?</b> {E(f.AbuseSummary)}</p>");
            if (f.AttackSteps.Count > 0)
            {
                sb.AppendLine("<p><b>Saldırı süreci:</b></p>");
                foreach (var s in f.AttackSteps)
                    sb.AppendLine($"<div class=\"step\"><b>{s.Order}. {E(s.Title)}</b><br/>{E(s.Description)}</div>");
            }
            sb.AppendLine($"<p><b>Düzeltme:</b> {E(f.Remediation)}</p>");
            sb.AppendLine($"<p><b>Nerede:</b> {E(f.RemediationWhere)}</p>");
            if (f.HasAdvisoryLink) sb.AppendLine($"<p><a href=\"{E(f.AdvisoryUrl)}\">Danışman</a></p>");
            sb.AppendLine("</div>");
        }

        sb.AppendLine("<p><i>Salt okunur değerlendirme. Exploit/PoC çalıştırılmadı; süreç anlatımı savunma amaçlıdır.</i></p></body></html>");
        return sb.ToString();
    }

    static string E(string? s) => System.Net.WebUtility.HtmlEncode(s ?? "");
}
