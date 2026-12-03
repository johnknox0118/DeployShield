package com.deployshield.scanner;

public enum ScanEventType {
    SCAN_STARTED,
    STAGE_STARTED,
    STAGE_PROGRESS,
    FINDING_DISCOVERED,
    STAGE_COMPLETED,
    SCAN_COMPLETED,
    SCAN_FAILED,
    SCAN_CANCELLED;

    public boolean isTerminal() {
        return this == SCAN_COMPLETED || this == SCAN_FAILED || this == SCAN_CANCELLED;
    }
}
