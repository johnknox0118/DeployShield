package com.deployshield.artifact.model;

public enum ArtifactScanStatus {
    QUEUED,
    ACQUIRING,
    VERIFYING,
    SCANNING,
    ANALYZING,
    COMPLETED,
    FAILED,
    CANCELLED,
    TIMED_OUT
}
