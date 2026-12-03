package com.deployshield.project;

import com.fasterxml.jackson.annotation.JsonInclude;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record ProjectSourceDto(
        String id,
        String projectId,
        SourceType type,
        String label,
        Long sizeBytes,
        SourceStatus status,
        String createdAt,
        String originalFilename,
        String repositoryUrl,
        String commitSha,
        int fileCount,
        long extractedSizeBytes,
        SourceLifecycleState lifecycleState,
        String failureReason,
        String sha256Digest
) {
    public static ProjectSourceDto from(ProjectSource source) {
        return new ProjectSourceDto(
                source.getId().toString(),
                source.getProject().getId().toString(),
                source.getType(),
                source.getLabel(),
                source.getSizeBytes(),
                source.getStatus(),
                source.getCreatedAt() != null ? source.getCreatedAt().toString() : java.time.Instant.now().toString(),
                source.getOriginalFilename(),
                source.getRepositoryUrl(),
                source.getCommitSha(),
                source.getFileCount(),
                source.getExtractedSizeBytes(),
                source.getLifecycleState(),
                source.getFailureReason(),
                source.getSha256Digest()
        );
    }
}
