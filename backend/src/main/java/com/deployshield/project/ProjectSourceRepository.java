package com.deployshield.project;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ProjectSourceRepository extends JpaRepository<ProjectSource, UUID> {
    List<ProjectSource> findAllByProjectIdOrderByCreatedAtDesc(UUID projectId);

    Optional<ProjectSource> findByIdAndProjectId(UUID id, UUID projectId);
}
