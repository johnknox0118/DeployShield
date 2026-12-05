package com.deployshield.remediation;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RemediationRuleVersionRepository extends JpaRepository<RemediationRuleVersionEntity, UUID> {
    List<RemediationRuleVersionEntity> findAllByActiveTrue();
    Optional<RemediationRuleVersionEntity> findByRuleIdAndVersionLabel(UUID ruleId, String versionLabel);
}
