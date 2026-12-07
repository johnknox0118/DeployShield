package com.deployshield.integration;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ConflictException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.finding.SecretRedactor;
import com.deployshield.finding.Severity;
import com.deployshield.integration.dto.IntegrationDtos;
import com.deployshield.integration.provider.CiProviderType;
import com.deployshield.integration.provider.ConnectivityStatus;
import com.deployshield.integration.provider.CredentialStatus;
import com.deployshield.integration.provider.IntegrationStatus;
import com.deployshield.integration.provider.PipelineExecutionStatus;
import com.deployshield.integration.security.IntegrationProperties;
import com.deployshield.notification.NotificationService;
import com.deployshield.project.GitUrlAndSsrfValidator;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Manages CI/CD integrations bound strictly to organization and project boundaries,
 * including canonical repository normalization, branch/environment restrictions,
 * connectivity status tracking, and safe disable/revoke lifecycle.
 */
@Service
public class CiIntegrationService {

    private static final Pattern CANONICAL_IDENTITY_PATTERN =
            Pattern.compile("^[a-z0-9._-]+/[a-z0-9._-]+$");
    private static final Set<String> VALID_ENVIRONMENTS =
            Set.of("DEVELOPMENT", "TESTING", "PRODUCTION");

    private final CiIntegrationRepository integrationRepository;
    private final CiIntegrationCredentialRepository credentialRepository;
    private final CiWebhookConfigRepository webhookConfigRepository;
    private final CiPipelineExecutionRepository executionRepository;
    private final ProjectRepository projectRepository;
    private final GitUrlAndSsrfValidator gitUrlValidator;
    private final IntegrationProperties integrationProperties;
    private final AuditService auditService;
    private final NotificationService notificationService;
    private final ObjectMapper objectMapper;
    private final Clock clock;

    public CiIntegrationService(
            CiIntegrationRepository integrationRepository,
            CiIntegrationCredentialRepository credentialRepository,
            CiWebhookConfigRepository webhookConfigRepository,
            CiPipelineExecutionRepository executionRepository,
            ProjectRepository projectRepository,
            GitUrlAndSsrfValidator gitUrlValidator,
            IntegrationProperties integrationProperties,
            AuditService auditService,
            NotificationService notificationService,
            ObjectMapper objectMapper,
            Clock clock
    ) {
        this.integrationRepository = integrationRepository;
        this.credentialRepository = credentialRepository;
        this.webhookConfigRepository = webhookConfigRepository;
        this.executionRepository = executionRepository;
        this.projectRepository = projectRepository;
        this.gitUrlValidator = gitUrlValidator;
        this.integrationProperties = integrationProperties;
        this.auditService = auditService;
        this.notificationService = notificationService;
        this.objectMapper = objectMapper;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public List<IntegrationDtos.CiIntegrationDto> listIntegrations(DeployShieldPrincipal principal, UUID projectId) {
        UUID orgId = principal.getOrganizationId();
        List<CiIntegrationEntity> rows = projectId != null
                ? integrationRepository.findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(projectId, orgId)
                : integrationRepository.findAllByOrganizationIdOrderByCreatedAtDesc(orgId);
        Map<UUID, Project> projectsById = projectRepository.findAllByOrganizationIdOrderByUpdatedAtDesc(orgId)
                .stream()
                .collect(java.util.stream.Collectors.toMap(Project::getId, p -> p));
        return rows.stream()
                .map(e -> toDto(e, projectsById.get(e.getProjectId())))
                .toList();
    }

    @Transactional(readOnly = true)
    public IntegrationDtos.CiIntegrationDto getIntegration(DeployShieldPrincipal principal, UUID integrationId) {
        CiIntegrationEntity entity = integrationRepository
                .findByIdAndOrganizationId(integrationId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("CI integration not found."));
        Project project = projectRepository.findByIdAndOrganizationId(entity.getProjectId(), principal.getOrganizationId())
                .orElse(null);
        return toDto(entity, project);
    }

    @Transactional
    public IntegrationDtos.CiIntegrationDto createIntegration(
            DeployShieldPrincipal principal,
            IntegrationDtos.CreateIntegrationRequest req,
            String clientIp
    ) {
        if (req == null || req.projectId() == null) {
            throw new BadRequestException("VALIDATION_ERROR", "projectId is required.");
        }
        UUID orgId = principal.getOrganizationId();
        Project project = projectRepository.findByIdAndOrganizationId(req.projectId(), orgId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));

        String name = normalizeName(req.integrationName());
        if (integrationRepository.existsByOrganizationIdAndIntegrationNameIgnoreCase(orgId, name)) {
            throw new ConflictException("DUPLICATE_INTEGRATION_NAME",
                    "An integration with this name already exists in your organization.");
        }

        CiProviderType provider = parseProviderType(req.providerType());
        String normalizedUrl = normalizeRepositoryUrl(req.repositoryUrl());
        String canonicalIdentity = normalizeCanonicalIdentity(req.canonicalRepoIdentity(), normalizedUrl);
        List<String> allowedRefs = normalizeAllowedRefs(req.allowedGitRefs());
        List<String> allowedEnvs = normalizeAllowedEnvironments(req.allowedEnvironments());

        Instant now = clock.instant();
        CiIntegrationEntity entity = new CiIntegrationEntity(
                orgId,
                project.getId(),
                name,
                provider,
                canonicalIdentity,
                normalizedUrl,
                writeJson(allowedRefs),
                writeJson(allowedEnvs),
                principal.getUserId(),
                principal.getEmail(),
                now
        );
        entity = integrationRepository.saveAndFlush(entity);

        auditService.record(
                orgId, principal.getUserId(), principal.getEmail(), entity.getId(),
                "CI_INTEGRATION_CREATED", "/api/v1/integrations", project.getName(),
                AuditResult.SUCCESS, clientIp,
                Map.of("provider", provider.name(), "canonicalRepoIdentity", canonicalIdentity)
        );

        return toDto(entity, project);
    }

    @Transactional
    public IntegrationDtos.CiIntegrationDto updateIntegration(
            DeployShieldPrincipal principal,
            UUID integrationId,
            IntegrationDtos.UpdateIntegrationRequest req,
            String clientIp
    ) {
        if (req == null) {
            throw new BadRequestException("VALIDATION_ERROR", "Update payload is required.");
        }
        UUID orgId = principal.getOrganizationId();
        CiIntegrationEntity entity = integrationRepository.findByIdAndOrganizationId(integrationId, orgId)
                .orElseThrow(() -> new ResourceNotFoundException("CI integration not found."));
        Project project = projectRepository.findByIdAndOrganizationId(entity.getProjectId(), orgId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));

        if (req.integrationName() != null && !req.integrationName().isBlank()) {
            String nextName = normalizeName(req.integrationName());
            if (!nextName.equalsIgnoreCase(entity.getIntegrationName())
                    && integrationRepository.existsByOrganizationIdAndIntegrationNameIgnoreCase(orgId, nextName)) {
                throw new ConflictException("DUPLICATE_INTEGRATION_NAME",
                        "An integration with this name already exists in your organization.");
            }
            entity.setIntegrationName(nextName);
        }

        if (req.repositoryUrl() != null && !req.repositoryUrl().isBlank()) {
            String normalizedUrl = normalizeRepositoryUrl(req.repositoryUrl());
            entity.setRepositoryUrl(normalizedUrl);
            if (req.canonicalRepoIdentity() == null || req.canonicalRepoIdentity().isBlank()) {
                entity.setCanonicalRepoIdentity(normalizeCanonicalIdentity(null, normalizedUrl));
            }
        }
        if (req.canonicalRepoIdentity() != null && !req.canonicalRepoIdentity().isBlank()) {
            entity.setCanonicalRepoIdentity(
                    normalizeCanonicalIdentity(req.canonicalRepoIdentity(), entity.getRepositoryUrl()));
        }
        if (req.allowedGitRefs() != null) {
            entity.setAllowedGitRefsJson(writeJson(normalizeAllowedRefs(req.allowedGitRefs())));
        }
        if (req.allowedEnvironments() != null) {
            entity.setAllowedEnvironmentsJson(writeJson(normalizeAllowedEnvironments(req.allowedEnvironments())));
        }
        entity.setUpdatedAt(clock.instant());
        entity = integrationRepository.saveAndFlush(entity);

        auditService.record(
                orgId, principal.getUserId(), principal.getEmail(), entity.getId(),
                "CI_INTEGRATION_UPDATED", "/api/v1/integrations/" + integrationId, project.getName(),
                AuditResult.SUCCESS, clientIp,
                Map.of("canonicalRepoIdentity", entity.getCanonicalRepoIdentity())
        );
        return toDto(entity, project);
    }

    @Transactional
    public IntegrationDtos.CiIntegrationDto setStatus(
            DeployShieldPrincipal principal,
            UUID integrationId,
            IntegrationStatus targetStatus,
            String clientIp
    ) {
        UUID orgId = principal.getOrganizationId();
        CiIntegrationEntity entity = integrationRepository.findByIdAndOrganizationId(integrationId, orgId)
                .orElseThrow(() -> new ResourceNotFoundException("CI integration not found."));
        Project project = projectRepository.findByIdAndOrganizationId(entity.getProjectId(), orgId).orElse(null);

        Instant now = clock.instant();
        entity.setStatus(targetStatus);
        if (targetStatus == IntegrationStatus.DISABLED) {
            entity.setConnectivityNote("Integration disabled by " + principal.getEmail() + "; continuation blocked.");
        } else if (targetStatus == IntegrationStatus.ACTIVE) {
            entity.setConnectivityNote("Integration enabled by " + principal.getEmail() + ".");
        }
        entity.setUpdatedAt(now);
        entity = integrationRepository.saveAndFlush(entity);

        auditService.record(
                orgId, principal.getUserId(), principal.getEmail(), entity.getId(),
                targetStatus == IntegrationStatus.ACTIVE ? "CI_INTEGRATION_ENABLED" : "CI_INTEGRATION_DISABLED",
                "/api/v1/integrations/" + integrationId,
                project != null ? project.getName() : "-",
                AuditResult.SUCCESS, clientIp, Map.of("status", targetStatus.name())
        );
        if (targetStatus != IntegrationStatus.ACTIVE) {
            notificationService.notifyProjectStakeholders(
                    orgId,
                    entity.getProjectId(),
                    "CI integration disabled",
                    Severity.MEDIUM,
                    "CI integration '" + entity.getIntegrationName() + "' was "
                            + targetStatus.name().toLowerCase(Locale.ROOT)
                            + "; automated CI continuation is now suspended."
            );
        }
        return toDto(entity, project);
    }

    @Transactional
    public void deleteIntegration(DeployShieldPrincipal principal, UUID integrationId, String clientIp) {
        UUID orgId = principal.getOrganizationId();
        CiIntegrationEntity entity = integrationRepository.findByIdAndOrganizationId(integrationId, orgId)
                .orElseThrow(() -> new ResourceNotFoundException("CI integration not found."));
        boolean hasActiveRuns = executionRepository.findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(
                        entity.getProjectId(), orgId).stream()
                .filter(e -> e.getIntegrationId().equals(integrationId))
                .anyMatch(e -> !e.getStatus().isTerminal());
        if (hasActiveRuns) {
            throw new ConflictException("INTEGRATION_HAS_ACTIVE_PIPELINES",
                    "Cancel or wait for running CI pipeline executions before deleting this integration.");
        }

        Project project = projectRepository.findByIdAndOrganizationId(entity.getProjectId(), orgId).orElse(null);
        String integrationName = entity.getIntegrationName();
        integrationRepository.delete(entity);

        auditService.record(
                orgId, principal.getUserId(), principal.getEmail(), integrationId,
                "CI_INTEGRATION_DELETED", "/api/v1/integrations/" + integrationId,
                project != null ? project.getName() : "-",
                AuditResult.SUCCESS, clientIp, Map.of("integrationName", integrationName)
        );
    }

    public List<String> parseStringList(String json) {
        if (json == null || json.isBlank()) {
            return List.of();
        }
        try {
            return objectMapper.readValue(json, new TypeReference<>() {});
        } catch (Exception ex) {
            return List.of();
        }
    }

    public boolean isGitRefAllowed(CiIntegrationEntity integration, String gitRef) {
        if (gitRef == null || gitRef.isBlank()) {
            return false;
        }
        List<String> allowed = parseStringList(integration.getAllowedGitRefsJson());
        if (allowed.isEmpty()) {
            return true;
        }
        String normalizedRef = stripRefPrefix(gitRef.trim());
        for (String pattern : allowed) {
            String cleanPattern = stripRefPrefix(pattern.trim());
            if ("*".equals(cleanPattern) || cleanPattern.equals(normalizedRef)) {
                return true;
            }
            if (cleanPattern.endsWith("/*")) {
                String prefix = cleanPattern.substring(0, cleanPattern.length() - 1);
                if (normalizedRef.startsWith(prefix)) {
                    return true;
                }
            }
        }
        return false;
    }

    public boolean isEnvironmentAllowed(CiIntegrationEntity integration, String environment) {
        String norm = normalizeEnvironment(environment);
        List<String> allowed = parseStringList(integration.getAllowedEnvironmentsJson());
        if (allowed.isEmpty()) {
            return VALID_ENVIRONMENTS.contains(norm);
        }
        return allowed.stream().anyMatch(e -> e.equalsIgnoreCase(norm) || "ALL".equalsIgnoreCase(e));
    }

    public static String normalizeEnvironment(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new BadRequestException("INVALID_ENVIRONMENT", "Environment is required.");
        }
        String upper = raw.trim().toUpperCase(Locale.ROOT);
        if ("DEV".equals(upper)) upper = "DEVELOPMENT";
        if ("TEST".equals(upper) || "QA".equals(upper)) upper = "TESTING";
        if ("PROD".equals(upper)) upper = "PRODUCTION";
        if (!VALID_ENVIRONMENTS.contains(upper)) {
            throw new BadRequestException("INVALID_ENVIRONMENT",
                    "Environment must be one of Development, Testing, or Production.");
        }
        return upper;
    }

    public static String normalizeCanonicalIdentity(String requestedIdentity, String repositoryUrl) {
        if (requestedIdentity != null && !requestedIdentity.isBlank()) {
            String cleaned = requestedIdentity.trim().toLowerCase(Locale.ROOT);
            if (cleaned.endsWith(".git")) {
                cleaned = cleaned.substring(0, cleaned.length() - 4);
            }
            if (!CANONICAL_IDENTITY_PATTERN.matcher(cleaned).matches()) {
                throw new BadRequestException("INVALID_CANONICAL_REPO",
                        "Canonical repository identity must use owner/repository format.");
            }
            return cleaned;
        }
        if (repositoryUrl != null && repositoryUrl.startsWith("file://")) {
            String tail = repositoryUrl.substring("file://".length()).replace('\\', '/');
            while (tail.endsWith("/")) tail = tail.substring(0, tail.length() - 1);
            String[] parts = tail.split("/");
            if (parts.length >= 2) {
                String candidate = (parts[parts.length - 2] + "/" + parts[parts.length - 1])
                        .toLowerCase(Locale.ROOT).replaceAll("\\.git$", "");
                if (CANONICAL_IDENTITY_PATTERN.matcher(candidate).matches()) {
                    return candidate;
                }
            }
            return "local/test-repo";
        }
        try {
            URI uri = new URI(repositoryUrl);
            String path = uri.getPath();
            if (path == null) {
                throw new BadRequestException("INVALID_REPOSITORY_PATH", "Repository path missing.");
            }
            while (path.startsWith("/")) path = path.substring(1);
            while (path.endsWith("/")) path = path.substring(0, path.length() - 1);
            if (path.endsWith(".git")) path = path.substring(0, path.length() - 4);
            String cleaned = path.toLowerCase(Locale.ROOT);
            if (!CANONICAL_IDENTITY_PATTERN.matcher(cleaned).matches()) {
                throw new BadRequestException("INVALID_CANONICAL_REPO",
                        "Repository URL must resolve cleanly to owner/repository.");
            }
            return cleaned;
        } catch (BadRequestException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new BadRequestException("INVALID_REPOSITORY_URL", "Malformed repository URL.");
        }
    }

    private String normalizeRepositoryUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new BadRequestException("INVALID_REPOSITORY_URL", "Repository URL is required.");
        }
        String trimmed = rawUrl.trim();
        if (integrationProperties.allowTestLocalGitRepo() && trimmed.startsWith("file://")) {
            if (trimmed.contains("..")) {
                throw new BadRequestException("INVALID_REPOSITORY_URL", "Path traversal in test repo URL is forbidden.");
            }
            return trimmed;
        }
        return gitUrlValidator.validateAndNormalizeUrl(trimmed);
    }

    private static String normalizeName(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new BadRequestException("VALIDATION_ERROR", "Integration name is required.");
        }
        String clean = SecretRedactor.redactText(raw.trim());
        if (clean.length() < 3 || clean.length() > 120) {
            throw new BadRequestException("VALIDATION_ERROR", "Integration name must be between 3 and 120 characters.");
        }
        return clean;
    }

    private static CiProviderType parseProviderType(String raw) {
        if (raw == null || raw.isBlank()) {
            return CiProviderType.GITHUB_ACTIONS;
        }
        try {
            return CiProviderType.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException ex) {
            throw new BadRequestException("UNSUPPORTED_CI_PROVIDER", "Unsupported CI provider: " + raw);
        }
    }

    private static List<String> normalizeAllowedRefs(List<String> requested) {
        if (requested == null || requested.isEmpty()) {
            return List.of("refs/heads/main");
        }
        Set<String> clean = new LinkedHashSet<>();
        for (String item : requested) {
            if (item == null || item.isBlank()) continue;
            String trimmed = item.trim();
            if (trimmed.contains("..") || trimmed.chars().anyMatch(Character::isWhitespace)) {
                throw new BadRequestException("INVALID_GIT_REF", "Invalid Git ref pattern: " + trimmed);
            }
            clean.add(trimmed);
        }
        return clean.isEmpty() ? List.of("refs/heads/main") : List.copyOf(clean);
    }

    private static List<String> normalizeAllowedEnvironments(List<String> requested) {
        if (requested == null || requested.isEmpty()) {
            return List.of("DEVELOPMENT", "TESTING", "PRODUCTION");
        }
        Set<String> out = new LinkedHashSet<>();
        for (String item : requested) {
            if (item == null || item.isBlank()) continue;
            out.add(normalizeEnvironment(item));
        }
        return out.isEmpty() ? List.of("DEVELOPMENT", "TESTING", "PRODUCTION") : List.copyOf(out);
    }

    private static String stripRefPrefix(String ref) {
        if (ref.startsWith("refs/heads/")) {
            return ref.substring("refs/heads/".length());
        }
        if (ref.startsWith("refs/tags/")) {
            return "tags/" + ref.substring("refs/tags/".length());
        }
        return ref;
    }

    private String writeJson(List<String> values) {
        try {
            return objectMapper.writeValueAsString(values);
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to serialize JSON array.", ex);
        }
    }

    public IntegrationDtos.CiIntegrationDto toDto(CiIntegrationEntity entity, Project project) {
        List<IntegrationDtos.IntegrationCredentialDto> credentials = credentialRepository
                .findAllByIntegrationIdAndOrganizationIdOrderByCreatedAtDesc(entity.getId(), entity.getOrganizationId())
                .stream()
                .map(MachineCredentialService::toDto)
                .toList();
        IntegrationDtos.WebhookConfigSummaryDto webhookDto = webhookConfigRepository
                .findByIntegrationIdAndOrganizationId(entity.getId(), entity.getOrganizationId())
                .map(w -> toWebhookSummaryDto(w, entity.getId()))
                .orElse(null);
        return new IntegrationDtos.CiIntegrationDto(
                entity.getId().toString(),
                entity.getOrganizationId().toString(),
                entity.getProjectId().toString(),
                project != null ? project.getName() : "-",
                entity.getIntegrationName(),
                entity.getProviderType().name(),
                entity.getCanonicalRepoIdentity(),
                entity.getRepositoryUrl(),
                parseStringList(entity.getAllowedGitRefsJson()),
                parseStringList(entity.getAllowedEnvironmentsJson()),
                entity.getStatus().name(),
                entity.getConnectivityStatus().name(),
                entity.getConnectivityNote(),
                entity.getCreatedByEmail(),
                entity.getLastInteractionAt() != null ? entity.getLastInteractionAt().toString() : null,
                entity.getCreatedAt().toString(),
                entity.getUpdatedAt().toString(),
                webhookDto,
                credentials
        );
    }

    public static IntegrationDtos.WebhookConfigSummaryDto toWebhookSummaryDto(
            CiWebhookConfigEntity w, UUID integrationId
    ) {
        return new IntegrationDtos.WebhookConfigSummaryDto(
                integrationId.toString(),
                w.getProviderType().name(),
                w.getSecretVersion(),
                w.getStatus(),
                w.getActivatedAt().toString(),
                w.getRotatedAt() != null ? w.getRotatedAt().toString() : null,
                "/api/v1/webhooks/github/" + integrationId
        );
    }
}
