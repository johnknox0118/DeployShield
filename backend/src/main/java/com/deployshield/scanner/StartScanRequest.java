package com.deployshield.scanner;

import com.deployshield.common.Environment;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.UUID;

public record StartScanRequest(
        @NotNull(message = "Project ID is required.")
        UUID projectId,

        @NotNull(message = "Source ID is required.")
        UUID sourceId,

        @NotEmpty(message = "At least one scanner type must be selected.")
        @Size(max = 10, message = "Too many scanners specified.")
        List<String> scanners,

        @NotNull(message = "Environment is required.")
        Environment environment,

        @Size(max = 60, message = "Policy profile must be at most 60 characters.")
        String policyProfile
) {
}
