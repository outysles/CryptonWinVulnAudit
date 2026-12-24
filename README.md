<p align="center">
  <img src="docs/readme-hero.png" alt="Crypton WinVulnAudit" width="100%">
</p>

# Crypton WinVulnAudit

> Taşınabilir Windows CVE / KEV ve yapılandırma denetimi

Crypton WinVulnAudit, tek bir Windows makinesinin işletim sistemi, yüklü güncellemeleri, uygulamaları, hizmetleri ve güvenlik yapılandırmasını salt okunur envanterler; gömülü CVE kataloğu, CISA KEV ve yapılandırma sezgiselleriyle eşleştirip Türkçe düzeltme metinleriyle önceliklendirir.

## Öne çıkanlar

- **Sistem envanteri:** OS / build / UBR, yüklü KB'ler, uygulamalar (ad, sürüm, yayıncı), hizmetler
- **Yapılandırma sezgiselleri:** AlwaysInstallElevated, UAC kapalı / sessiz yükseltme, Autologon, LSA RunAsPPL, Defender gerçek zamanlı koruma, tırnaksız hizmet yolu, sunucuda Print Spooler
- **CVE eşleştirme:** gömülü katalog; KB eksikliği veya ürün adına göre, "potansiyel" güvenle
- **CISA KEV** güncellemesi (isteğe bağlı, düğmeyle) ve KEV → Kritik önceliklendirme; "Önce bunları düzelt" listesi
- **Bulgu başına anlatım:** neden risk, nasıl kötüye kullanılabilir, düzeltme, nerede
- **HTML rapor** ve Türkçe düzeltme metinleri

## Güvenlik ve sınırlar

- Kayıt defteri ve WMI yalnızca okunur; istismar veya PoC kodu yok; yönetici gerektirmez
- Ağ erişimi yalnızca "CVE veritabanını güncelle" düğmesiyle (CISA KEV); telemetri yok
- Sınırlar: sürüm karşılaştırması yapılmaz, gömülü katalog küçüktür (9 CVE) ve KEV güncellemesi mevcut kayıtları günceller; bulgular doğrulama gerektirir
- Önbellek `%LOCALAPPDATA%\WinVulnAudit\cve-cache.json` dosyasına yazılır

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonWinVulnAudit.exe
```

Derleme için .NET 10 SDK gerekir.

## Yetkili kullanım

Yalnızca size ait veya yazılı yetkiniz olan sistemlerde kullanın. Araç savunma, denetim ve farkındalık amaçlıdır; kötüye kullanım sorumluluğu kullanıcıya aittir.

---

<sub>.NET 10 · WPF · Türkçe arayüz · Crypton araç ailesinin bir parçasıdır.</sub>
