package com.deployshield.intelligence;

import com.fasterxml.jackson.annotation.JsonInclude;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record IntelligenceHealthDto(
        String providerKey,
        String displayName,
        boolean available,
        String freshnessStatus,
        String providerVersion,
        String lastSyncStartedAt,
        String lastSyncSucceededAt,
        String lastError,
        long recordCount,
        String attributionNotice
) {
}
