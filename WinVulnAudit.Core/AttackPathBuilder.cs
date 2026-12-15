namespace WinVulnAudit.Core;

/// <summary>
/// Bulgulara savunma odaklı saldırı zinciri anlatımı ekler.
/// Exploit/PoC çalıştırmaz; yalnızca "önce şuraya erişir → sonra buraya sıçrar" süreç bilgisi üretir.
/// </summary>
public static class AttackPathBuilder
{
    public static void Enrich(IEnumerable<VulnFinding> findings)
    {
        foreach (var f in findings)
            EnrichOne(f);
    }

    public static void EnrichOne(VulnFinding f)
    {
        if (f.CveId.StartsWith("CONFIG-", StringComparison.OrdinalIgnoreCase))
            FillConfig(f);
        else
            FillCve(f);
        RemediationLocalizer.LocalizeFinding(f);
    }

    static void FillCve(VulnFinding f)
    {
        f.Category = string.IsNullOrWhiteSpace(f.Category) ? "CVE / yama" : f.Category;
        var kev = f.KnownExploited;
        var impact = (f.Impact ?? "").ToLowerInvariant();

        f.AbuseSummary = kev
            ? "CISA KEV’de yer alan, gerçek saldırılarda kullanıldığı bilinen bir açık; yama eksik sistemler öncelikli hedeftir."
            : "Saldırgan, eşleşen ürün/OS yüzeyinde bu CVE’yi kamuya açık bilgilere göre kötüye kullanmayı deneyebilir.";

        f.AttackSteps =
        [
            Step(1, "Hedef keşfi",
                "Açık olan ürün, OS sürümü veya eksik KB yüzeyi taranır; bu makine eşleşen envanter sinyali verdiği için listede."),
            Step(2, "İlk erişim",
                FirstAccessHint(impact, kev)),
            Step(3, "Kötüye kullanım / yükseltme",
                AbuseHint(impact, kev)),
            Step(4, "Sonraki adım",
                "Elde edilen yetkiyle kalıcılık, kimlik bilgisi toplama veya ağ içinde yanal hareket hedeflenir. Bu noktada yama ve sertleştirme zinciri keser."),
        ];

        f.RemediationWhere =
            "Windows Update (Ayarlar → Windows Update) veya WSUS/Intune ile ilgili KB’yi yükleyin. " +
            "PowerShell (yönetici): Get-HotFix | Sort-Object InstalledOn -Descending. " +
            "Resmi danışman bağlantısından Microsoft Update Guide’ı doğrulayın.";
        if (string.IsNullOrWhiteSpace(f.Remediation))
            f.Remediation = "Üretici yamasını uygulayın; mümkünse KEV öncelikli yama politikasına alın.";
    }

    static string FirstAccessHint(string impact, bool kev) =>
        impact.Contains("remote") || impact.Contains("rce") || impact.Contains("code")
            ? "Uzak hizmet, paylaşım veya istemci bileşeni üzerinden ayak basma denenebilir (ağdan veya kullanıcı etkileşimiyle)."
            : kev
                ? "Kimlik avı, açık RDP/VPN veya zaten ele geçirilmiş hesapla makineye ulaşılır; ardından KEV’deki kötüye kullanım kalıbı uygulanır."
                : "Yerel oturum, zararlı ek veya zayıf hizmet yüzeyi ile ayak basılır; CVE’nin etki sınıfına göre ilerlenir.";

    static string AbuseHint(string impact, bool kev)
    {
        if (impact.Contains("privilege") || impact.Contains("escalat") || impact.Contains("yetki"))
            return "Düşük yetkili süreçten yönetici/SYSTEM’e sıçrama hedeflenir; ardından korumalı kaynaklara erişim açılır.";
        if (impact.Contains("credential") || impact.Contains("kimlik"))
            return "Bellek, kayıt defteri veya kimlik deposundan kimlik bilgisi sızdırma / yeniden kullanım hedeflenir.";
        if (kev)
            return "KEV kaydındaki bilinen istismar zinciri izlenir (genelde uzaktan veya yerel kod yürütme → yetki genişletme). Ayrıntılı PoC bu araçta çalıştırılmaz.";
        return "Açık sınıfına göre kod yürütme, hizmet çökertme veya yapılandırma değiştirme ile kontrol genişletilir.";
    }

    static void FillConfig(VulnFinding f)
    {
        f.Category = "Yerel yapılandırma";
        var id = f.CveId.ToUpperInvariant();

        if (id.Contains("ALWAYS-INSTALL"))
        {
            f.AbuseSummary = "Düşük yetkili kullanıcı, yükseltilmiş MSI kurulumuyla SYSTEM yetkisi alabilir.";
            f.AttackSteps =
            [
                Step(1, "Yerel düşük yetki", "Saldırgan veya içeriden biri standart kullanıcı oturumuna sahiptir."),
                Step(2, "Kötü amaçlı MSI", "SYSTEM olarak kurulacak bir paket hazırlanır (AlwaysInstallElevated her iki hive’da 1)."),
                Step(3, "Yükseltme", "MSI kurulumu SYSTEM bağlamında çalışır → tam kontrol."),
                Step(4, "Kalıcılık", "Yeni hizmet, görev veya hesap ile kalıcılık kurulabilir."),
            ];
            f.RemediationWhere =
                "Win+R → regedit → HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer ve HKCU\\...\\Installer. " +
                "AlwaysInstallElevated = 0. GPO: Bilgisayar Yapılandırması → Yönetim Şablonları → Windows Bileşenleri → Windows Installer.";
        }
        else if (id.Contains("UAC-DISABLED") || id.Contains("UAC-SILENT"))
        {
            f.AbuseSummary = "UAC zayıf/kapalıysa yükseltilmiş işlemler kullanıcıya fark ettirmeden ilerleyebilir.";
            f.AttackSteps =
            [
                Step(1, "Ayak basma", "Kullanıcı bağlamında kod çalışır (ek, indirilen, makro)."),
                Step(2, "Sessiz yükseltme", "UAC istemi yok veya zayıf → yüksek bütünlüklü süreç açılır."),
                Step(3, "Savunma baypası", "Yönetici haklarıyla kalıcılık ve güvenlik ürünü zayıflatma kolaylaşır."),
            ];
            f.RemediationWhere =
                "Ayarlar → Hesaplar → Oturum açma seçenekleri / UAC kaydırıcısı; veya regedit: HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System (EnableLUA, ConsentPromptBehaviorAdmin).";
        }
        else if (id.Contains("AUTOLOGON"))
        {
            f.AbuseSummary = "Kayıtlı otomatik oturum parolası fiziksel veya konsol erişiminde ifşa olur.";
            f.AttackSteps =
            [
                Step(1, "Konsol / fiziksel erişim", "Makineye veya hipervizör konsoluna ulaşılır."),
                Step(2, "Parola okuma", "Winlogon DefaultPassword / ilgili kayıt değerlerinden kimlik alınır."),
                Step(3, "Yeniden kullanım", "Aynı kimlik ağ veya diğer sistemlerde denenir."),
            ];
            f.RemediationWhere =
                "netplwiz / kontrol paneli kullanıcı hesapları → otomatik oturumu kapatın. regedit: HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon (AutoAdminLogon=0, DefaultPassword sil).";
        }
        else if (id.Contains("LSA-NO-PPL"))
        {
            f.AbuseSummary = "LSA korumasızsa bellekten kimlik bilgisi sızdırma yüzeyi artar.";
            f.AttackSteps =
            [
                Step(1, "Yönetici ayak basma", "Yerel yönetici veya SYSTEM’e yakın yetki gerekir."),
                Step(2, "LSA belleği", "lsass bellek dökümü / enjeksiyon ile kimlik materyali hedeflenir."),
                Step(3, "Yanal hareket", "Elde edilen ticket/parola hash ile diğer hostlara geçilir."),
            ];
            f.RemediationWhere =
                "regedit: HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa → RunAsPPL=1 (desteklenen sürüm). GPO / Credential Guard ile birlikte değerlendirin. Değişiklik yeniden başlatma ister.";
        }
        else if (id.Contains("DEFENDER-OFF"))
        {
            f.AbuseSummary = "Gerçek zamanlı koruma kapalıysa zararlı yükler daha az engellenir.";
            f.AttackSteps =
            [
                Step(1, "İndirme / bırakma", "Zararlı dosya veya script makineye gelir."),
                Step(2, "Çalıştırma", "Gerçek zamanlı tarama olmadığı için yük daha kolay çalışır."),
                Step(3, "Kalıcılık", "Savunma zayıfken kalıcılık ve yanal hareket hızlanır."),
            ];
            f.RemediationWhere =
                "Windows Güvenliği → Virüs ve tehdit koruması → gerçek zamanlı korumayı açın. PowerShell (yönetici): Set-MpPreference -DisableRealtimeMonitoring $false. GPO ile kilitleyin.";
        }
        else if (id.Contains("UNQUOTED-SVC"))
        {
            f.AbuseSummary = "Boşluklu, tırnaksız hizmet yolu yanlış ikilinin SYSTEM olarak çalışmasına yol açabilir.";
            f.AttackSteps =
            [
                Step(1, "Yazılabilir dizin", "Saldırgan hizmet yolundaki boşluktan önceki klasöre yazabiliyorsa sahte ikili bırakır."),
                Step(2, "Hizmet yeniden başlar", "Otomatik/manuel hizmet başlayınca Windows yanlış yolu çözümleyebilir."),
                Step(3, "SYSTEM kodu", "Sahte ikili SYSTEM hesabıyla çalışır → yerel yetki yükseltme."),
            ];
            f.RemediationWhere =
                "Win+R → services.msc → ilgili hizmet → Özellikler → yol. regedit: HKLM\\SYSTEM\\CurrentControlSet\\Services\\<ad> → ImagePath değerini tırnaklayın. sc qc <hizmetadı> ile doğrulayın.";
        }
        else if (id.Contains("SPOOLER"))
        {
            f.AbuseSummary = "Print Spooler sunucuda açıkken PrintNightmare sınıfı yükseltme yüzeyi oluşur.";
            f.AttackSteps =
            [
                Step(1, "Ağ veya yerel erişim", "Yazıcı / spooler API yüzeyine erişilir."),
                Step(2, "Spooler kötüye kullanımı", "Bilinen PrintNightmare kalıplarıyla yetki yükseltme veya uzaktan kod denenebilir."),
                Step(3, "Domain etkisi", "Sunucuda SYSTEM sonrası domain kaynaklarına sıçrama riski artar."),
            ];
            f.RemediationWhere =
                "services.msc → Print Spooler → Durdur / Devre dışı (gerekmiyorsa). PowerShell: Stop-Service Spooler; Set-Service Spooler -StartupType Disabled. PrintNightmare KB’lerini doğrulayın.";
        }
        else
        {
            f.AbuseSummary = "Yanlış yapılandırma, saldırgana yerel yetki veya kalıcılık kolaylığı sağlar.";
            f.AttackSteps =
            [
                Step(1, "Keşif", "Yerel ayar ve hizmetler salt okunur taranır."),
                Step(2, "Kötüye kullanım", "Zayıf ayar, yükseltme veya kimlik ifşası için kullanılır."),
                Step(3, "Genişleme", "Kazanılan yetkiyle kalıcılık veya yanal hareket hedeflenir."),
            ];
            f.RemediationWhere = "İlgili Windows ayarı, kayıt defteri veya GPO üzerinden düzeltin; değişiklikten sonra yeniden tarayın.";
        }
    }

    static AttackStep Step(int n, string title, string desc) => new()
    {
        Order = n,
        Title = title,
        Description = desc,
    };
}
