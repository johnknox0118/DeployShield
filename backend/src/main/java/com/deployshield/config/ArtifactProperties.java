package com.deployshield.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "deployshield.artifact")
public record ArtifactProperties(
        int maxConcurrentScans,
        int maxQueueSize,
        long scanTimeoutSeconds,
        long registryRequestTimeoutSeconds,
        long maxManifestBytes,
        long maxBlobBytes,
        long maxTotalArtifactBytes,
        long authorizationMaxAgeHours,
        long scanMaxAgeHours,
        boolean allowPrivateNetworkRegistryForTesting
) {
    public ArtifactProperties {
        if (maxConcurrentScans <= 0) {
            maxConcurrentScans = 2;
        }
        if (maxQueueSize <= 0) {
            maxQueueSize = 16;
        }
        if (scanTimeoutSeconds <= 0) {
            scanTimeoutSeconds = 240L;
        }
        if (registryRequestTimeoutSeconds <= 0) {
            registryRequestTimeoutSeconds = 30L;
        }
        if (maxManifestBytes <= 0) {
            maxManifestBytes = 4L * 1024L * 1024L;
        }
        if (maxBlobBytes <= 0) {
            maxBlobBytes = 256L * 1024L * 1024L;
        }
        if (maxTotalArtifactBytes <= 0) {
            maxTotalArtifactBytes = 512L * 1024L * 1024L;
        }
        if (authorizationMaxAgeHours <= 0) {
            authorizationMaxAgeHours = 24L;
        }
        if (scanMaxAgeHours <= 0) {
            scanMaxAgeHours = 72L;
        }
    }
}
