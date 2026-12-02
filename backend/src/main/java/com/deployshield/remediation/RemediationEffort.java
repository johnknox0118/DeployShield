package com.deployshield.remediation;

import com.fasterxml.jackson.annotation.JsonValue;

public enum RemediationEffort {
    LOW("Low"),
    MEDIUM("Medium"),
    HIGH("High");

    private final String label;

    RemediationEffort(String label) {
        this.label = label;
    }

    @JsonValue
    public String getLabel() {
        return label;
    }
}
