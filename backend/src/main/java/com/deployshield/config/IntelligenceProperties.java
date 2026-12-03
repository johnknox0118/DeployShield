package com.deployshield.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "deployshield.intelligence")
public record IntelligenceProperties(
        boolean syncEnabled,
        long scheduledIntervalMinutes,
        long requestTimeoutSeconds,
        long maxResponseBytes,
        int maxRetries,
        long initialBackoffMs,
        long staleThresholdHours,
        boolean allowInsecureTestUrls,
        String nvdUrl,
        String nvdApiKey,
        long nvdRateDelayMs,
        String kevUrl,
        String epssUrl,
        String osvUrl
) {
    public IntelligenceProperties {
        if (scheduledIntervalMinutes <= 0) scheduledIntervalMinutes = 360L;
        if (requestTimeoutSeconds <= 0) requestTimeoutSeconds = 15L;
        if (maxResponseBytes <= 0) maxResponseBytes = 25L * 1024L * 1024L;
        if (maxRetries <= 0) maxRetries = 3;
        if (initialBackoffMs <= 0) initialBackoffMs = 1000L;
        if (staleThresholdHours <= 0) staleThresholdHours = 24L;
        if (nvdUrl == null || nvdUrl.isBlank()) nvdUrl = "https://services.nvd.nist.gov/rest/json/cves/2.0";
        if (nvdApiKey == null) nvdApiKey = "";
        if (nvdRateDelayMs <= 0) {
            nvdRateDelayMs = nvdApiKey.isBlank() ? 6200L : 650L;
        }
        if (kevUrl == null || kevUrl.isBlank()) {
            kevUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
        }
        if (epssUrl == null || epssUrl.isBlank()) epssUrl = "https://api.first.org/data/v1/epss";
        if (osvUrl == null || osvUrl.isBlank()) osvUrl = "https://api.osv.dev/v1/vulns";
    }
}
