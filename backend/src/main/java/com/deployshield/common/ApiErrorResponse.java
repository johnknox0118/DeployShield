package com.deployshield.common;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.util.Map;

/**
 * Error DTO matching the frontend HTTP client contract:
 * {@code { code, message, fieldErrors }}.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record ApiErrorResponse(
        String code,
        String message,
        Map<String, String> fieldErrors
) {
    public ApiErrorResponse(String code, String message) {
        this(code, message, null);
    }
}
