package com.deployshield.project;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record ConnectRepositoryRequest(
        @NotBlank(message = "Repository URL is required")
        @Size(max = 512, message = "Repository URL is too long")
        String repositoryUrl
) {
}
