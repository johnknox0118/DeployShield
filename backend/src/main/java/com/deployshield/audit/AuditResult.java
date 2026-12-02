package com.deployshield.audit;

import com.fasterxml.jackson.annotation.JsonValue;

public enum AuditResult {
    SUCCESS("Success"),
    DENIED("Denied");

    private final String label;

    AuditResult(String label) {
        this.label = label;
    }

    @JsonValue
    public String getLabel() {
        return label;
    }
}
