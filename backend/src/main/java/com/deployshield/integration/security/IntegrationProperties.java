package com.deployshield.integration.security;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "deployshield.integration")
public record IntegrationProperties(
        String webhookMasterKey,
        boolean allowTestLocalGitRepo,
        int maxCredentialLifetimeDays,
        int defaultCredentialLifetimeDays,
        int maxWebhookPayloadBytes,
        int maxConcurrentPipelines,
        int maxQueueSize,
        int executionTimeoutSeconds,
        int rateLimitPerMinute
) {
    public IntegrationProperties {
        if (maxCredentialLifetimeDays <= 0) maxCredentialLifetimeDays = 365;
        if (defaultCredentialLifetimeDays <= 0) defaultCredentialLifetimeDays = 90;
        if (maxWebhookPayloadBytes <= 0) maxWebhookPayloadBytes = 262_144;
        if (maxConcurrentPipelines <= 0) maxConcurrentPipelines = 2;
        if (maxQueueSize <= 0) maxQueueSize = 20;
        if (executionTimeoutSeconds <= 0) executionTimeoutSeconds = 300;
        if (rateLimitPerMinute <= 0) rateLimitPerMinute = 120;
    }
}
