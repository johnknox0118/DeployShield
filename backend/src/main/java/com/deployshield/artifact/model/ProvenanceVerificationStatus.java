package com.deployshield.artifact.model;

public enum ProvenanceVerificationStatus {
    VERIFIED,
    MISSING,
    INVALID_ATTESTATION,
    DIGEST_MISMATCH,
    UNTRUSTED_BUILDER,
    SOURCE_MISMATCH,
    ERROR
}
