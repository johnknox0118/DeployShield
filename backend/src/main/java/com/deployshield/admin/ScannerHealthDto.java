package com.deployshield.admin;

import com.fasterxml.jackson.annotation.JsonInclude;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record ScannerHealthDto(
        String name,
        String status,
        String version,
        String updatedAt,
        Boolean available,
        Boolean dbAvailable,
        String dbVersion,
        String dbUpdatedAt,
        Boolean cacheReady,
        String workerStatus,
        Long queueSize,
        Long runningCount,
        String lastSuccessfulScanAt,
        String errorMessage
) {
    public ScannerHealthDto(String name, String status, String version, String updatedAt) {
        this(name, status, version, updatedAt, null, null, null, null, null, null, null, null, null, null);
    }
}
