package com.deployshield.artifact.model;

public enum DigestVerificationStatus {
    PENDING,
    VERIFIED,
    FAILED,
    MISMATCH,
    TAG_ONLY_UNPINNED
}
