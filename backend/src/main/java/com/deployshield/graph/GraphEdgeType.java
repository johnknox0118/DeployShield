package com.deployshield.graph;

import com.fasterxml.jackson.annotation.JsonValue;

public enum GraphEdgeType {
    EXPOSES("exposes"),
    CONTAINS("contains"),
    DEPENDS_ON("depends_on"),
    CONNECTS_TO("connects_to"),
    USES_SECRET("uses_secret"),
    HAS_PERMISSION("has_permission"),
    AFFECTED_BY("affected_by");

    private final String label;

    GraphEdgeType(String label) {
        this.label = label;
    }

    @JsonValue
    public String getLabel() {
        return label;
    }
}
