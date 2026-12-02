package com.deployshield.project;

import com.deployshield.common.BadRequestException;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;
import java.util.Arrays;

public enum RepoType {
    ZIP("ZIP"),
    LOCAL("Local"),
    GIT("Git"),
    CONTAINER("Container");

    private final String label;

    RepoType(String label) {
        this.label = label;
    }

    @JsonValue
    public String getLabel() {
        return label;
    }

    @JsonCreator
    public static RepoType fromValue(String value) {
        if (value == null) {
            return null;
        }
        return Arrays.stream(values())
                .filter(r -> r.label.equalsIgnoreCase(value.trim()) || r.name().equalsIgnoreCase(value.trim()))
                .findFirst()
                .orElseThrow(() -> new BadRequestException("INVALID_REPO_TYPE", "Unsupported repository type: " + value));
    }
}
