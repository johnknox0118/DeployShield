package com.deployshield.scanner;

public enum ScanLifecycleState {
    QUEUED(ScanStatus.RUNNING),
    RUNNING(ScanStatus.RUNNING),
    COMPLETED(ScanStatus.COMPLETED),
    FAILED(ScanStatus.FAILED),
    CANCELLED(ScanStatus.CANCELLED),
    TIMED_OUT(ScanStatus.FAILED);

    private final ScanStatus contractStatus;

    ScanLifecycleState(ScanStatus contractStatus) {
        this.contractStatus = contractStatus;
    }

    public ScanStatus toContractStatus() {
        return contractStatus;
    }

    public boolean isTerminal() {
        return this == COMPLETED || this == FAILED || this == CANCELLED || this == TIMED_OUT;
    }

    public boolean isActive() {
        return this == QUEUED || this == RUNNING;
    }
}
