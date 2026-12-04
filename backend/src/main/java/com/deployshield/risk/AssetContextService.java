package com.deployshield.risk;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Manages authorized organization-scoped project asset context metadata with immutable change history.
 * Maps UNKNOWN inputs to NULL to respect strict PostgreSQL CHECK constraints without guessing production tier.
 */
@Service
public class AssetContextService {

    private static final Set<String> ALLOWED_ENV = Set.of("DEVELOPMENT", "TESTING", "STAGING", "PRODUCTION", "UNKNOWN");
    private static final Set<String> ALLOWED_CRIT = Set.of("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN");
    private static final Set<String> ALLOWED_SENS = Set.of("RESTRICTED", "CONFIDENTIAL", "INTERNAL", "PUBLIC", "UNKNOWN");
    private static final Set<String> ALLOWED_TIER = Set.of("TIER_1", "TIER_2", "TIER_3", "UNKNOWN");

    private final AssetContextRepository assetContextRepository;
    private final AssetContextHistoryRepository historyRepository;
    private final ProjectRepository projectRepository;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;

    public AssetContextService(
            AssetContextRepository assetContextRepository,
            AssetContextHistoryRepository historyRepository,
            ProjectRepository projectRepository,
            AuditService auditService,
            ObjectMapper objectMapper
    ) {
        this.assetContextRepository = assetContextRepository;
        this.historyRepository = historyRepository;
        this.projectRepository = projectRepository;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
    }

    @Transactional(readOnly = true)
    public AssetContextEntity findRaw(UUID organizationId, UUID projectId) {
        return assetContextRepository.findByProjectIdAndOrganizationId(projectId, organizationId).orElse(null);
    }

    @Transactional(readOnly = true)
    public RiskDtos.AssetContextDto getAssetContext(UUID organizationId, UUID projectId) {
        requireProject(projectId, organizationId);
        AssetContextEntity entity = assetContextRepository.findByProjectIdAndOrganizationId(projectId, organizationId).orElse(null);
        return toDto(projectId, entity);
    }

    @Transactional(readOnly = true)
    public List<RiskDtos.AssetContextHistoryDto> getHistory(UUID organizationId, UUID projectId) {
        requireProject(projectId, organizationId);
        return historyRepository.findAllByProjectIdAndOrganizationIdOrderByChangedAtDesc(projectId, organizationId).stream()
                .map(h -> new RiskDtos.AssetContextHistoryDto(
                        h.getId().toString(),
                        h.getChangedByEmail(),
                        h.getPreviousJson(),
                        h.getCurrentJson(),
                        h.getJustification(),
                        h.getChangedAt().toString()
                ))
                .toList();
    }

    @Transactional
    public RiskDtos.AssetContextDto updateAssetContext(
            DeployShieldPrincipal principal,
            UUID projectId,
            RiskDtos.UpdateAssetContextRequest req,
            String clientIp
    ) {
        Project project = requireProject(projectId, principal.getOrganizationId());

        String envTier = normalizeAllowedToNullable(req.environmentTier(), ALLOWED_ENV, "environmentTier");
        String criticality = normalizeAllowedToNullable(req.businessCriticality(), ALLOWED_CRIT, "businessCriticality");
        String sensitivity = normalizeAllowedToNullable(req.dataSensitivity(), ALLOWED_SENS, "dataSensitivity");
        String importance = normalizeAllowedToNullable(req.serviceImportance(), ALLOWED_TIER, "serviceImportance");
        String justification = req.justification() != null ? req.justification().trim() : null;
        if (justification != null && justification.length() > 480) {
            justification = justification.substring(0, 480);
        }

        AssetContextEntity entity = assetContextRepository
                .findByProjectIdAndOrganizationId(projectId, principal.getOrganizationId())
                .orElseGet(() -> new AssetContextEntity(principal.getOrganizationId(), projectId));

        String previousJson = toSnapshotJson(entity);
        Instant now = Instant.now();

        entity.setEnvironmentTier(envTier);
        entity.setBusinessCriticality(criticality);
        entity.setDataSensitivity(sensitivity);
        entity.setServiceImportance(importance);
        entity.setJustification(justification);
        entity.setConfiguredByUserId(principal.getUserId());
        entity.setConfiguredByEmail(principal.getEmail());
        entity.setConfiguredAt(now);
        entity.touch();
        entity = assetContextRepository.save(entity);

        String currentJson = toSnapshotJson(entity);

        historyRepository.save(new AssetContextHistoryEntity(
                principal.getOrganizationId(),
                projectId,
                principal.getUserId(),
                principal.getEmail(),
                previousJson,
                currentJson,
                justification,
                now
        ));

        auditService.record(
                principal.getOrganizationId(),
                principal.getUserId(),
                principal.getEmail(),
                projectId,
                "ASSET_CONTEXT_UPDATED",
                "/api/v1/projects/" + projectId + "/asset-context",
                project.getName(),
                AuditResult.SUCCESS,
                clientIp,
                Map.of(
                        "environmentTier", envTier != null ? envTier : "UNKNOWN",
                        "businessCriticality", criticality != null ? criticality : "UNKNOWN",
                        "dataSensitivity", sensitivity != null ? sensitivity : "UNKNOWN",
                        "serviceImportance", importance != null ? importance : "UNKNOWN"
                )
        );

        return toDto(projectId, entity);
    }

    private Project requireProject(UUID projectId, UUID organizationId) {
        return projectRepository.findByIdAndOrganizationId(projectId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
    }

    private static String normalizeAllowedToNullable(String raw, Set<String> allowed, String field) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String norm = raw.trim().toUpperCase(Locale.ROOT);
        if (!allowed.contains(norm)) {
            throw new BadRequestException("INVALID_ASSET_CONTEXT", "Invalid value '" + norm + "' for " + field + ". Allowed: " + allowed);
        }
        return "UNKNOWN".equals(norm) ? null : norm;
    }

    private String toSnapshotJson(AssetContextEntity e) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("environmentTier", e.getEnvironmentTier() != null ? e.getEnvironmentTier() : "UNKNOWN");
        map.put("businessCriticality", e.getBusinessCriticality() != null ? e.getBusinessCriticality() : "UNKNOWN");
        map.put("dataSensitivity", e.getDataSensitivity() != null ? e.getDataSensitivity() : "UNKNOWN");
        map.put("serviceImportance", e.getServiceImportance() != null ? e.getServiceImportance() : "UNKNOWN");
        try {
            return objectMapper.writeValueAsString(map);
        } catch (Exception ex) {
            return "{}";
        }
    }

    public static RiskDtos.AssetContextDto toDto(UUID projectId, AssetContextEntity entity) {
        if (entity == null || entity.getConfiguredAt() == null) {
            return new RiskDtos.AssetContextDto(
                    projectId.toString(), "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN",
                    false, null, null, null
            );
        }
        return new RiskDtos.AssetContextDto(
                projectId.toString(),
                entity.getEnvironmentTier() != null ? entity.getEnvironmentTier() : "UNKNOWN",
                entity.getBusinessCriticality() != null ? entity.getBusinessCriticality() : "UNKNOWN",
                entity.getDataSensitivity() != null ? entity.getDataSensitivity() : "UNKNOWN",
                entity.getServiceImportance() != null ? entity.getServiceImportance() : "UNKNOWN",
                true,
                entity.getConfiguredByEmail(),
                entity.getConfiguredAt().toString(),
                entity.getJustification()
        );
    }
}
