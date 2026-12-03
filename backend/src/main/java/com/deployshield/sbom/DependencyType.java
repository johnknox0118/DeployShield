package com.deployshield.sbom;

import com.fasterxml.jackson.annotation.JsonValue;

public enum DependencyType {
    DIRECT("direct"),
    TRANSITIVE("transitive"),
    UNKNOWN("unknown");

    private final String label;

    DependencyType(String label) {
        this.label = label;
    }

    @JsonValue
    public String getLabel() {
        return label;
    }
}
