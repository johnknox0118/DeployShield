package com.deployshield.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "deployshield.admin.bootstrap")
public record AdminBootstrapProperties(
        String email,
        String password,
        String name
) {
}
