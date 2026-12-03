package com.deployshield.project;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface ProjectSourceRepository extends JpaRepository<ProjectSource, UUID> {
    List<ProjectSource> findAllByProjectIdOrderByCreatedAtDesc(UUID projectId);

    Optional<ProjectSource> findByIdAndProjectId(UUID id, UUID projectId);

    @Query("SELECT s FROM ProjectSource s JOIN FETCH s.project p WHERE s.id = :sourceId AND s.project.id = :projectId AND p.organization.id = :orgId")
    Optional<ProjectSource> findOwnedSource(
            @Param("sourceId") UUID sourceId,
            @Param("projectId") UUID projectId,
            @Param("orgId") UUID orgId
    );

    long countByProjectId(UUID projectId);

    boolean existsByProjectIdAndLifecycleStateIn(UUID projectId, List<SourceLifecycleState> states);

    List<ProjectSource> findAllByLifecycleStateIn(List<SourceLifecycleState> states);
}
