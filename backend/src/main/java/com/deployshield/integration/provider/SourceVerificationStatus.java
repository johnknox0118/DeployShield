package com.deployshield.integration.provider;

public enum SourceVerificationStatus {
    PENDING,
    VERIFIED_COMMIT,
    UNVERIFIED_ARCHIVE,
    VERIFICATION_FAILED,
    MISMATCH
}
