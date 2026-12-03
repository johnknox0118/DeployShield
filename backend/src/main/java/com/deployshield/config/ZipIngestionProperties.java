package com.deployshield.config;

import jakarta.validation.constraints.Min;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "deployshield.ingestion.zip")
public record ZipIngestionProperties(
        @Min(1024) long maxCompressedBytes,
        @Min(1024) long maxExtractedBytes,
        @Min(1) int maxFileCount,
        @Min(1) int maxDepth,
        @Min(1024) long maxSingleFileBytes,
        @Min(2) int maxCompressionRatio,
        @Min(5) int timeoutSeconds
) {
}
