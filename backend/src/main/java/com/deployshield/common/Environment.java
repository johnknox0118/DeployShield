package com.deployshield.common;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;
import java.util.Arrays;

public enum Environment {
    DEVELOPMENT("Development"),
    TESTING("Testing"),
    PRODUCTION("Production");

    private final String label;

    Environment(String label) {
        this.label = label;
    }

    @JsonValue
    public String getLabel() {
        return label;
    }

    @JsonCreator
    public static Environment fromValue(String value) {
        if (value == null) {
            return null;
        }
        return Arrays.stream(values())
                .filter(e -> e.label.equalsIgnoreCase(value.trim()) || e.name().equalsIgnoreCase(value.trim()))
                .findFirst()
                .orElseThrow(() -> new BadRequestException("INVALID_ENVIRONMENT", "Unsupported environment: " + value));
    }
}
