package com.deployshield.config;

import jakarta.validation.constraints.NotBlank;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "deployshield.app")
public record AppProperties(
        @NotBlank String version,
        @NotBlank String defaultOrganizationName,
        @NotBlank String defaultOrganizationSlug
) {
}
