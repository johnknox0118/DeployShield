package com.deployshield.remediation;

public enum RemediationApplicability {
    APPLICABLE,
    CONDITIONALLY_APPLICABLE,
    MANUAL_REVIEW_REQUIRED,
    INSUFFICIENT_CONTEXT,
    FIX_NOT_AVAILABLE,
    UNSUPPORTED
}
