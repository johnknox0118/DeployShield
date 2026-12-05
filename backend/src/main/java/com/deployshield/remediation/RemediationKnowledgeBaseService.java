package com.deployshield.remediation;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Manages versioned remediation knowledge-base rules in PostgreSQL while remaining usable
 * deterministically in offline unit and research evaluation runs.
 */
@Service
public class RemediationKnowledgeBaseService {

    private static final Logger log = LoggerFactory.getLogger(RemediationKnowledgeBaseService.class);

    private final RemediationRuleRepository ruleRepository;
    private final RemediationRuleVersionRepository versionRepository;
    private final ObjectMapper objectMapper;

    public RemediationKnowledgeBaseService(
            RemediationRuleRepository ruleRepository,
            RemediationRuleVersionRepository versionRepository,
            ObjectMapper objectMapper
    ) {
        this.ruleRepository = ruleRepository;
        this.versionRepository = versionRepository;
        this.objectMapper = objectMapper;
    }

    @PostConstruct
    public void initBaselineRules() {
        try {
            ensureBaselineRulesSeeded();
        } catch (Exception ex) {
            log.warn("Deferred baseline remediation rule seeding: {}", ex.getMessage());
        }
    }

    @Transactional
    public Map<String, UUID> ensureBaselineRulesSeeded() {
        Map<String, UUID> versionIdByRuleCode = new LinkedHashMap<>();
        Instant now = Instant.now();
        for (RemediationRuleRegistry.RuleDefinition def : RemediationRuleRegistry.baselineRules()) {
            RemediationRuleEntity rule = ruleRepository.findByRuleCode(def.ruleCode()).orElse(null);
            if (rule == null) {
                rule = ruleRepository.save(new RemediationRuleEntity(
                        UUID.randomUUID(), def.ruleCode(), def.findingCategory(), def.name(), true, now));
            }
            RemediationRuleVersionEntity ver = versionRepository
                    .findByRuleIdAndVersionLabel(rule.getId(), RemediationRuleRegistry.KNOWLEDGE_BASE_VERSION)
                    .orElse(null);
            if (ver == null) {
                ver = versionRepository.save(new RemediationRuleVersionEntity(
                        UUID.randomUUID(),
                        rule.getId(),
                        RemediationRuleRegistry.KNOWLEDGE_BASE_VERSION,
                        toJson(def.scannerRulePatterns()),
                        toJson(def.supportedTechnologies()),
                        def.applicabilityConditions(),
                        def.actionType(),
                        def.title(),
                        def.description(),
                        def.correctiveAction(),
                        def.requiredEvidence(),
                        toJson(def.prerequisites()),
                        def.compatibilityConsiderations(),
                        def.operationalImpact(),
                        def.verificationMethod(),
                        toJson(def.documentationRefs()),
                        def.limitations(),
                        def.defaultEffort(),
                        true,
                        now
                ));
            }
            versionIdByRuleCode.put(def.ruleCode(), ver.getId());
        }
        return versionIdByRuleCode;
    }

    public RemediationRuleRegistry.RuleDefinition findRule(String ruleCode) {
        for (var def : RemediationRuleRegistry.baselineRules()) {
            if (def.ruleCode().equals(ruleCode)) {
                return def;
            }
        }
        return RemediationRuleRegistry.baselineRules().get(RemediationRuleRegistry.baselineRules().size() - 1);
    }

    private String toJson(List<String> list) {
        try {
            return objectMapper.writeValueAsString(list);
        } catch (Exception ex) {
            return "[]";
        }
    }
}
