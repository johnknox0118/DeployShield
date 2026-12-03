package com.deployshield.admin;

import com.fasterxml.jackson.annotation.JsonInclude;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record ScannerHealthDto(
        String name,
        String status,
        String version,
        String updatedAt
) {
}
