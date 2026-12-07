package com.deployshield.integration.provider;

public enum PipelineExecutionStatus {
    RECEIVED,
    VALIDATING,
    SOURCE_INGESTION,
    SCAN_QUEUED,
    SCANNING,
    SECURITY_ANALYSIS,
    POLICY_EVALUATION,
    COMPLETED,
    FAILED,
    CANCELLED,
    TIMED_OUT;

    public boolean isTerminal() {
        return this == COMPLETED || this == FAILED || this == CANCELLED || this == TIMED_OUT;
    }

    public boolean canTransitionTo(PipelineExecutionStatus next) {
        if (this.isTerminal() || next == null) {
            return false;
        }
        return switch (next) {
            case FAILED, CANCELLED, TIMED_OUT -> true;
            case VALIDATING -> this == RECEIVED;
            case SOURCE_INGESTION -> this == VALIDATING || this == RECEIVED;
            case SCAN_QUEUED -> this == SOURCE_INGESTION;
            case SCANNING -> this == SCAN_QUEUED || this == SOURCE_INGESTION;
            case SECURITY_ANALYSIS -> this == SCANNING;
            case POLICY_EVALUATION -> this == SECURITY_ANALYSIS || this == SCANNING;
            case COMPLETED -> this == POLICY_EVALUATION;
            default -> false;
        };
    }
}
