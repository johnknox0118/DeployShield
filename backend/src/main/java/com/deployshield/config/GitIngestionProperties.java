package com.deployshield.config;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotEmpty;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "deployshield.ingestion.git")
public record GitIngestionProperties(
        boolean enabled,
        @NotEmpty List<String> allowedHosts,
        @Min(1024) long maxExtractedBytes,
        @Min(1) int maxFileCount,
        @Min(1) int maxDepth,
        @Min(1024) long maxSingleFileBytes,
        @Min(5) int timeoutSeconds,
        @Min(0) int maxRedirects
) {
}
