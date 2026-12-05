package com.deployshield.remediation;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RemediationRuleRepository extends JpaRepository<RemediationRuleEntity, UUID> {
    Optional<RemediationRuleEntity> findByRuleCode(String ruleCode);
}
