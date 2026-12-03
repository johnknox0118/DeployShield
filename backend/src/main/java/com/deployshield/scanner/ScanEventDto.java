package com.deployshield.scanner;

import com.fasterxml.jackson.annotation.JsonInclude;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record ScanEventDto(
        String scanId,
        String timestamp,
        ScanEventType type,
        String stage,
        Integer progress,
        String message,
        String findingId
) {
    public static ScanEventDto from(ScanEventEntity e) {
        return new ScanEventDto(
                e.getScanId().toString(),
                e.getOccurredAt().toString(),
                e.getEventType(),
                e.getStage(),
                e.getProgress(),
                e.getMessage(),
                e.getFindingId() != null ? e.getFindingId().toString() : null
        );
    }
}
