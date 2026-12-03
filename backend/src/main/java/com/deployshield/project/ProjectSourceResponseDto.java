package com.deployshield.project;

import com.fasterxml.jackson.annotation.JsonInclude;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record ProjectSourceResponseDto(
        ProjectSourceDto source,
        String message
) {
}
