package com.deployshield.artifact.model;

public enum SignatureVerificationStatus {
    VERIFIED,
    MISSING,
    INVALID_SIGNATURE,
    UNTRUSTED_SIGNER,
    REVOKED,
    ERROR
}
