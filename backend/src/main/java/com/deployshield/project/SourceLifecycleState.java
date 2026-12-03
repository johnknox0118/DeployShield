package com.deployshield.project;

public enum SourceLifecycleState {
    PENDING(SourceStatus.RECEIVED),
    PROCESSING(SourceStatus.RECEIVED),
    READY(SourceStatus.READY),
    FAILED(SourceStatus.REJECTED),
    DELETING(SourceStatus.REJECTED);

    private final SourceStatus contractStatus;

    SourceLifecycleState(SourceStatus contractStatus) {
        this.contractStatus = contractStatus;
    }

    public SourceStatus toContractStatus() {
        return contractStatus;
    }
}
