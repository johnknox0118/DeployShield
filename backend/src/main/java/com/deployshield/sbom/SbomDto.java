package com.deployshield.sbom;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.util.List;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record SbomDto(
        String format,
        String specVersion,
        String generatedAt,
        Integer componentCount,
        String sha256Digest,
        String scanId,
        String scannerVersion,
        List<SbomComponentDto> components
) {
}
