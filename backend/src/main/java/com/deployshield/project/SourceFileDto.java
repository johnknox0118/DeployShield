package com.deployshield.project;

public record SourceFileDto(
        String id,
        String sourceId,
        String relativePath,
        String fileName,
        String fileExtension,
        SourceFileCategory category,
        long sizeBytes,
        String sha256Digest
) {
    public static SourceFileDto from(SourceFile sf) {
        return new SourceFileDto(
                sf.getId().toString(),
                sf.getSource().getId().toString(),
                sf.getRelativePath(),
                sf.getFileName(),
                sf.getFileExtension(),
                sf.getCategory(),
                sf.getSizeBytes(),
                sf.getSha256Digest()
        );
    }
}
