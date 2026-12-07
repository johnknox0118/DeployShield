package com.deployshield.schedule.repository;

import com.deployshield.schedule.model.ScanScheduleEntity;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ScanScheduleRepository extends JpaRepository<ScanScheduleEntity, UUID> {
    List<ScanScheduleEntity> findAllByOrganizationIdOrderByCreatedAtDesc(UUID organizationId);
    List<ScanScheduleEntity> findAllByEnabledTrueAndNextRunAtLessThanEqual(Instant cutoff);
    Optional<ScanScheduleEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
}
