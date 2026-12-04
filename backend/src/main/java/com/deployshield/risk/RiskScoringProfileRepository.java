package com.deployshield.risk;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface RiskScoringProfileRepository extends JpaRepository<RiskScoringProfileEntity, UUID> {
    Optional<RiskScoringProfileEntity> findByProfileKeyAndOrganizationIdIsNull(String profileKey);

    Optional<RiskScoringProfileEntity> findByProfileKeyAndOrganizationId(String profileKey, UUID organizationId);

    @Query("SELECT p FROM RiskScoringProfileEntity p WHERE p.organizationId IS NULL OR p.organizationId = :orgId ORDER BY p.systemBaseline DESC, p.createdAt ASC")
    List<RiskScoringProfileEntity> findAllAccessible(@Param("orgId") UUID organizationId);
}
