package com.deployshield.project;

import com.deployshield.common.Environment;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record UpdateProjectRequest(
        @Size(min = 2, max = 80, message = "Project name must be between 2 and 80 characters")
        @Pattern(regexp = "^[A-Za-z0-9._\\- ]+$", message = "Project name contains unsupported characters")
        String name,

        @Size(max = 500, message = "Description must be at most 500 characters")
        String description,

        Environment environment,

        @Size(min = 1, max = 80, message = "Technology must be between 1 and 80 characters")
        String technology,

        ProjectStatus status
) {
}
