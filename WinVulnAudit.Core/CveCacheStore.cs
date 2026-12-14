using System.Text.Json;

namespace WinVulnAudit.Core;

public static class CveCacheStore
{
    static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    public static string CacheDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WinVulnAudit");

    public static string CacheFilePath => Path.Combine(CacheDirectory, "cve-cache.json");

    public static CveDatabase LoadOrSeed()
    {
        try
        {
            if (File.Exists(CacheFilePath))
            {
                var json = File.ReadAllText(CacheFilePath);
                var db = JsonSerializer.Deserialize<CveDatabase>(json, JsonOpts);
                if (db?.Records.Count > 0)
                {
                    EnrichLinks(db);
                    return db;
                }
            }
        }
        catch { /* fall through */ }

        var seed = CveSeedData.CreateEmbedded();
        try
        {
            Directory.CreateDirectory(CacheDirectory);
            Save(seed);
        }
        catch { /* read-only media */ }
        return seed;
    }

    public static void Save(CveDatabase db)
    {
        Directory.CreateDirectory(CacheDirectory);
        db.UpdatedUtc = DateTime.UtcNow;
        EnrichLinks(db);
        var json = JsonSerializer.Serialize(db, JsonOpts);
        File.WriteAllText(CacheFilePath, json);
    }

    static void EnrichLinks(CveDatabase db)
    {
        var seedById = CveSeedData.CreateEmbedded().Records
            .ToDictionary(r => r.Id, StringComparer.OrdinalIgnoreCase);
        foreach (var rec in db.Records)
        {
            if (seedById.TryGetValue(rec.Id, out var seed))
            {
                if (string.IsNullOrWhiteSpace(rec.AdvisoryUrl)) rec.AdvisoryUrl = seed.AdvisoryUrl;
                if (string.IsNullOrWhiteSpace(rec.ExploitUrl) && !string.IsNullOrWhiteSpace(seed.ExploitUrl))
                    rec.ExploitUrl = seed.ExploitUrl;
                if (rec.HasPublicExploit == null && seed.HasPublicExploit != null)
                    rec.HasPublicExploit = seed.HasPublicExploit;
            }
            if (string.IsNullOrWhiteSpace(rec.AdvisoryUrl))
                rec.AdvisoryUrl = CveLinkBuilder.ResolveAdvisoryUrl(rec);
            if (string.IsNullOrWhiteSpace(rec.ExploitUrl) && (rec.InKev || rec.HasPublicExploit == true))
                rec.ExploitUrl = CveLinkBuilder.ResolveExploitUrl(rec);
        }
    }
}