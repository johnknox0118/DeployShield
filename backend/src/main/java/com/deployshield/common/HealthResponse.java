package com.deployshield.common;

import java.time.Instant;

/**
 * Contract DTO for {@code GET /api/v1/health}.
 * {@code status} must be one of {@code UP}, {@code DOWN}, or {@code DEGRADED}.
 */
public record HealthResponse(
        String status,
        String version,
        Instant checkedAt
) {
}
