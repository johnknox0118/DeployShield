package com.deployshield.remediation;

public enum RemediationVerificationOutcome {
    VERIFIED_RESOLVED_WITHIN_SCAN_SCOPE,
    STILL_PRESENT,
    PARTIALLY_ADDRESSED,
    INCONCLUSIVE,
    MANUAL_VERIFICATION_REQUIRED
}
