package com.deployshield.remediation;

import com.fasterxml.jackson.annotation.JsonValue;

public enum RemediationState {
    PRIORITIZED("prioritized"),
    PLANNED("planned"),
    COMPLETED("completed");

    private final String label;

    RemediationState(String label) {
        this.label = label;
    }

    @JsonValue
    public String getLabel() {
        return label;
    }
}
