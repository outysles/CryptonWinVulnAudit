# Crypton WinVulnAudit

> Taşınabilir Windows CVE / KEV ve yapılandırma hijyeni tarayıcısı — yerel, salt okunur, WPF / .NET.

![Crypton WinVulnAudit](docs/hero.jpg)

**Crypton WinVulnAudit**, tek makinede yüklü yazılımları ve Windows yapılandırmasını envanterler; bilinen CVE / CISA KEV eşleşmeleri ile yapılandırma sezgisellerini birleştirip öncelikli bulgular ve düzeltme önerileri üretir. Hiçbir şeyi istismar etmez veya değiştirmez.

## Öne çıkanlar

- **Sistem envanteri** — OS, yüklü ürünler, sürümler
- **CVE / KEV eşleştirme** — çevrimdışı önbellek + isteğe bağlı feed güncelleme
- **Yapılandırma hijyeni** — yetki yükseltme ve sertleştirme sezgiselleri
- **Saldırı yolu özeti** — bulguları zincir mantığıyla gruplama
- **Rapor** — HTML / Markdown / CSV; Türkçe düzeltme metinleri

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonWinVulnAudit.exe
```

## Yetkili kullanım

Yalnızca size ait veya yazılı yetkiniz olan Windows uçlarında çalıştırın. Telemetri yoktur; veriler yerelde kalır.
