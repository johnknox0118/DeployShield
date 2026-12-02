package com.deployshield.user;

import com.deployshield.common.BadRequestException;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;
import java.util.Arrays;

/**
 * RBAC roles matching the frontend {@code Role} union.
 */
public enum Role {
    DEVELOPER("Developer", "ROLE_DEVELOPER"),
    SECURITY_ANALYST("Security Analyst", "ROLE_SECURITY_ANALYST"),
    REVIEWER("Reviewer", "ROLE_REVIEWER"),
    ADMINISTRATOR("Administrator", "ROLE_ADMINISTRATOR");

    private final String label;
    private final String authority;

    Role(String label, String authority) {
        this.label = label;
        this.authority = authority;
    }

    @JsonValue
    public String getLabel() {
        return label;
    }

    public String getAuthority() {
        return authority;
    }

    @JsonCreator
    public static Role fromValue(String value) {
        if (value == null) {
            return null;
        }
        return Arrays.stream(values())
                .filter(r -> r.label.equalsIgnoreCase(value.trim()) || r.name().equalsIgnoreCase(value.trim()))
                .findFirst()
                .orElseThrow(() -> new BadRequestException("INVALID_ROLE", "Unsupported role: " + value));
    }
}
