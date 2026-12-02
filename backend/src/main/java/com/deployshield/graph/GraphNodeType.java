package com.deployshield.graph;

import com.fasterxml.jackson.annotation.JsonValue;

public enum GraphNodeType {
    INTERNET("internet"),
    ENDPOINT("endpoint"),
    SERVICE("service"),
    CONTAINER("container"),
    DEPENDENCY("dependency"),
    SECRET("secret"),
    IDENTITY("identity"),
    DATABASE("database"),
    FILE("file"),
    FINDING("finding");

    private final String label;

    GraphNodeType(String label) {
        this.label = label;
    }

    @JsonValue
    public String getLabel() {
        return label;
    }
}
