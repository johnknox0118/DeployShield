package com.deployshield.config;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "deployshield.storage")
public record StorageProperties(
        @NotBlank String root,
        @Min(1048576) long maxTotalBytes,
        @Min(1) int maxConcurrentImports,
        @Min(1) int tempRetentionMinutes
) {
}
