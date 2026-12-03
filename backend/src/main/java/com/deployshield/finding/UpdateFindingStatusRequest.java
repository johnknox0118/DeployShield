package com.deployshield.finding;

import jakarta.validation.constraints.NotNull;

public record UpdateFindingStatusRequest(
        @NotNull(message = "Finding status is required.")
        FindingStatus status
) {
}
