package com.deployshield.graph;

import com.deployshield.risk.RiskClassification;
import com.deployshield.risk.RiskEvidenceState;
import com.deployshield.risk.FindingRiskAssessmentEntity;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Produces deduplicated, snapshot-scoped graph nodes with stable identity keys and redacted metadata.
 */
public final class GraphNodeFactory {

    private final UUID snapshotId;
    private final UUID organizationId;
    private final UUID projectId;
    private final ObjectMapper objectMapper;
    private final Map<String, SecurityGraphNodeEntity> nodesByStableKey = new LinkedHashMap<>();

    public GraphNodeFactory(UUID snapshotId, UUID organizationId, UUID projectId, ObjectMapper objectMapper) {
        this.snapshotId = snapshotId;
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.objectMapper = objectMapper;
    }

    public SecurityGraphNodeEntity getOrCreate(
            String stableKey,
            GraphNodeType nodeType,
            String displayLabel,
            String sourceReference,
            RiskEvidenceState evidenceState,
            String riskLevel,
            Map<String, Object> metadata
    ) {
        String key = normalizeKey(stableKey);
        SecurityGraphNodeEntity existing = nodesByStableKey.get(key);
        if (existing != null) {
            if (severityRank(riskLevel) > severityRank(existing.getRiskLevel())) {
                existing.setRiskLevel(riskLevel);
            }
            return existing;
        }
        SecurityGraphNodeEntity node = new SecurityGraphNodeEntity(
                snapshotId, organizationId, projectId, key, nodeType,
                truncate(displayLabel, 250), truncate(sourceReference, 500),
                evidenceState != null ? evidenceState : RiskEvidenceState.UNKNOWN,
                normalizeRisk(riskLevel),
                null, null, null, null, null, null, null, null, null, null,
                serializeMetadata(metadata)
        );
        node.setId(UUID.randomUUID());
        nodesByStableKey.put(key, node);
        return node;
    }

    public SecurityGraphNodeEntity getOrCreateFindingNode(
            String stableKey,
            GraphNodeType nodeType,
            String displayLabel,
            String sourceReference,
            UUID findingId,
            String originalSeverity,
            FindingRiskAssessmentEntity assessment,
            Map<String, Object> metadata
    ) {
        String key = normalizeKey(stableKey);
        SecurityGraphNodeEntity existing = nodesByStableKey.get(key);
        if (existing != null) {
            return existing;
        }

        String riskLevel;
        RiskEvidenceState state = RiskEvidenceState.KNOWN;
        if (assessment != null) {
            riskLevel = assessment.getRiskClassification() == RiskClassification.INSUFFICIENT_CONTEXT
                    ? "INSUFFICIENT_CONTEXT"
                    : assessment.getRiskClassification().name();
            if (assessment.isInsufficientContext()) {
                state = RiskEvidenceState.UNKNOWN;
            } else if (assessment.getConflictingFactorsJson() != null && !assessment.getConflictingFactorsJson().equals("[]")) {
                state = RiskEvidenceState.CONFLICTING;
            } else if (assessment.getStaleFactorsJson() != null && !assessment.getStaleFactorsJson().equals("[]")) {
                state = RiskEvidenceState.STALE;
            }
        } else {
            riskLevel = normalizeRisk(originalSeverity);
            state = RiskEvidenceState.UNKNOWN;
        }

        SecurityGraphNodeEntity node = new SecurityGraphNodeEntity(
                snapshotId, organizationId, projectId, key, nodeType,
                truncate(displayLabel, 250), truncate(sourceReference, 500),
                state,
                riskLevel,
                findingId,
                assessment != null ? assessment.getId() : null,
                originalSeverity,
                assessment != null ? assessment.getContextualRiskScore() : null,
                assessment != null ? assessment.getLowerBoundScore() : null,
                assessment != null ? assessment.getUpperBoundScore() : null,
                assessment != null ? assessment.getEvidenceCoveragePercent() : BigDecimal.ZERO,
                assessment != null ? assessment.getProfileVersionLabel() : null,
                assessment != null ? assessment.getAlgorithmVersion() : null,
                assessment != null ? assessment.getAssessedAt() : null,
                serializeMetadata(metadata)
        );
        node.setId(UUID.randomUUID());
        nodesByStableKey.put(key, node);
        return node;
    }

    public Map<String, SecurityGraphNodeEntity> getNodesByStableKey() {
        return nodesByStableKey;
    }

    private String serializeMetadata(Map<String, Object> meta) {
        if (meta == null || meta.isEmpty()) return null;
        try {
            return objectMapper.writeValueAsString(meta);
        } catch (Exception ex) {
            return "{}";
        }
    }

    private static String normalizeKey(String raw) {
        return raw.length() <= 250 ? raw : Integer.toHexString(raw.hashCode()) + ":" + raw.substring(0, 230);
    }

    private static String normalizeRisk(String r) {
        return (r == null || r.isBlank()) ? "NONE" : r.trim().toUpperCase();
    }

    private static int severityRank(String r) {
        if (r == null) return 0;
        return switch (r.toUpperCase()) {
            case "CRITICAL" -> 5;
            case "HIGH" -> 4;
            case "MEDIUM" -> 3;
            case "LOW" -> 2;
            case "INFO" -> 1;
            default -> 0;
        };
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max - 3) + "...";
    }
}
