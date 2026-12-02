package com.deployshield.config;

import jakarta.validation.constraints.NotBlank;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "deployshield.security.cookie")
public record CookieProperties(
        boolean secure,
        @NotBlank String sameSite
) {
}
