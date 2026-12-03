package com.deployshield.finding;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record ReviewFindingRequest(
        @NotNull(message = "Finding review status is required.")
        FindingStatus status,
        @Size(max = 2000, message = "Justification must be 2000 characters or fewer.")
        String justification,
        @Size(max = 64, message = "Scope must be 64 characters or fewer.")
        String scope,
        String expiresAt
) {
}
