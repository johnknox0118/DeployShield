package com.deployshield.integration.security;

import java.util.Arrays;
import java.util.Locale;

public enum MachineScope {
    PIPELINE_TRIGGER("pipeline:trigger"),
    PIPELINE_READ("pipeline:read"),
    PIPELINE_CANCEL("pipeline:cancel"),
    GATE_READ("gate:read"),
    ARTIFACT_REGISTER("artifact:register"),
    ARTIFACT_SCAN("artifact:scan"),
    ARTIFACT_GATE_READ("artifact:gate:read");

    private final String value;

    MachineScope(String value) {
        this.value = value;
    }

    public String getValue() {
        return value;
    }

    public static MachineScope fromString(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("Empty machine scope");
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT);
        return Arrays.stream(values())
                .filter(s -> s.value.equals(norm) || s.name().equalsIgnoreCase(norm))
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Unsupported machine scope: " + raw));
    }
}
