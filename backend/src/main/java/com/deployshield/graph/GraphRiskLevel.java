package com.deployshield.graph;

import com.fasterxml.jackson.annotation.JsonValue;

public enum GraphRiskLevel {
    CRITICAL("critical"),
    HIGH("high"),
    MEDIUM("medium"),
    LOW("low"),
    NONE("none");

    private final String label;

    GraphRiskLevel(String label) {
        this.label = label;
    }

    @JsonValue
    public String getLabel() {
        return label;
    }
}
