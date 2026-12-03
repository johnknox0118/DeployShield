package com.deployshield.project;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface SourceFileRepository extends JpaRepository<SourceFile, UUID> {
    List<SourceFile> findAllBySourceIdAndProjectIdOrderByRelativePathAsc(UUID sourceId, UUID projectId);

    List<SourceFile> findAllBySourceIdAndProjectIdAndCategoryOrderByRelativePathAsc(
            UUID sourceId,
            UUID projectId,
            SourceFileCategory category
    );
}
