package com.deployshield.integration;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.finding.SecretRedactor;
import com.deployshield.finding.Severity;
import com.deployshield.integration.dto.IntegrationDtos;
import com.deployshield.integration.provider.CredentialStatus;
import com.deployshield.integration.provider.IntegrationStatus;
import com.deployshield.integration.security.IntegrationProperties;
import com.deployshield.integration.security.MachineScope;
import com.deployshield.integration.security.MachineTokenHasher;
import com.deployshield.notification.NotificationService;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Issues, lists, rotates, and revokes scoped opaque machine bearer tokens.
 * Plaintext secrets are shown once at creation/rotation and never stored or recoverable.
 */
@Service
public class MachineCredentialService {

    private static final ObjectMapper STATIC_MAPPER = new ObjectMapper();

    private final CiIntegrationRepository integrationRepository;
    private final CiIntegrationCredentialRepository credentialRepository;
    private final ProjectRepository projectRepository;
    private final MachineTokenHasher tokenHasher;
    private final IntegrationProperties integrationProperties;
    private final AuditService auditService;
    private final NotificationService notificationService;
    private final ObjectMapper objectMapper;
    private final Clock clock;

    public MachineCredentialService(
            CiIntegrationRepository integrationRepository,
            CiIntegrationCredentialRepository credentialRepository,
            ProjectRepository projectRepository,
            MachineTokenHasher tokenHasher,
            IntegrationProperties integrationProperties,
            AuditService auditService,
            NotificationService notificationService,
            ObjectMapper objectMapper,
            Clock clock
    ) {
        this.integrationRepository = integrationRepository;
        this.credentialRepository = credentialRepository;
        this.projectRepository = projectRepository;
        this.tokenHasher = tokenHasher;
        this.integrationProperties = integrationProperties;
        this.auditService = auditService;
        this.notificationService = notificationService;
        this.objectMapper = objectMapper;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public List<IntegrationDtos.IntegrationCredentialDto> listCredentials(
            DeployShieldPrincipal principal,
            UUID integrationId
    ) {
        UUID orgId = principal.getOrganizationId();
        integrationRepository.findByIdAndOrganizationId(integrationId, orgId)
                .orElseThrow(() -> new ResourceNotFoundException("CI integration not found."));
        return credentialRepository
                .findAllByIntegrationIdAndOrganizationIdOrderByCreatedAtDesc(integrationId, orgId)
                .stream()
                .map(MachineCredentialService::toDto)
                .toList();
    }

    @Transactional
    public IntegrationDtos.GeneratedCredentialResponseDto createCredential(
            DeployShieldPrincipal principal,
            UUID integrationId,
            IntegrationDtos.CreateCredentialRequest req,
            String clientIp
    ) {
        UUID orgId = principal.getOrganizationId();
        CiIntegrationEntity integration = integrationRepository.findByIdAndOrganizationId(integrationId, orgId)
                .orElseThrow(() -> new ResourceNotFoundException("CI integration not found."));
        if (integration.getStatus() != IntegrationStatus.ACTIVE) {
            throw new BadRequestException("INTEGRATION_NOT_ACTIVE",
                    "Credentials cannot be issued while the integration is " + integration.getStatus().name() + ".");
        }
        Project project = projectRepository.findByIdAndOrganizationId(integration.getProjectId(), orgId).orElse(null);

        String label = normalizeLabel(req != null ? req.label() : null);
        List<String> scopes = normalizeScopes(req != null ? req.scopes() : null);
        int days = resolveExpiryDays(req != null ? req.expiresInDays() : null);

        Instant now = clock.instant();
        Instant expiresAt = now.plus(days, ChronoUnit.DAYS);
        MachineTokenHasher.GeneratedToken generated = tokenHasher.generateToken();

        CiIntegrationCredentialEntity entity = new CiIntegrationCredentialEntity(
                orgId,
                integration.getId(),
                generated.publicCredentialId(),
                label,
                generated.tokenHashHex(),
                writeJson(scopes),
                expiresAt,
                principal.getEmail(),
                now
        );
        entity = credentialRepository.saveAndFlush(entity);

        auditService.record(
                orgId, principal.getUserId(), principal.getEmail(), entity.getId(),
                "CI_CREDENTIAL_CREATED", "/api/v1/integrations/" + integrationId + "/credentials",
                project != null ? project.getName() : "-",
                AuditResult.SUCCESS, clientIp,
                Map.of("publicCredentialId", entity.getPublicCredentialId(), "scopes", scopes, "expiresInDays", days)
        );
        notificationService.notifyProjectStakeholders(
                orgId,
                integration.getProjectId(),
                "CI credential created",
                Severity.INFO,
                "Machine credential '" + entity.getLabel() + "' (" + entity.getPublicCredentialId()
                        + ") created for CI integration '" + integration.getIntegrationName() + "'."
        );

        return new IntegrationDtos.GeneratedCredentialResponseDto(
                toDto(entity),
                generated.plaintextToken(),
                "Copy this machine token now. DeployShield stores only an irreversible SHA-256 hash and cannot display it again."
        );
    }

    @Transactional
    public IntegrationDtos.GeneratedCredentialResponseDto rotateCredential(
            DeployShieldPrincipal principal,
            UUID integrationId,
            UUID credentialId,
            String clientIp
    ) {
        UUID orgId = principal.getOrganizationId();
        CiIntegrationEntity integration = integrationRepository.findByIdAndOrganizationId(integrationId, orgId)
                .orElseThrow(() -> new ResourceNotFoundException("CI integration not found."));
        CiIntegrationCredentialEntity existing = credentialRepository
                .findByIdAndIntegrationIdAndOrganizationId(credentialId, integrationId, orgId)
                .orElseThrow(() -> new ResourceNotFoundException("CI credential not found."));

        Instant now = clock.instant();
        existing.setStatus(CredentialStatus.REVOKED);
        existing.setRevokedAt(now);
        existing.setRevokedByEmail(principal.getEmail());
        existing.setUpdatedAt(now);
        credentialRepository.saveAndFlush(existing);

        List<String> preservedScopes = parseScopes(existing.getAllowedScopesJson());
        String newLabel = existing.getLabel().endsWith("(rotated)")
                ? existing.getLabel()
                : truncate(existing.getLabel() + " (rotated)", 120);
        int remainingOrDefaultDays = integrationProperties.defaultCredentialLifetimeDays();

        MachineTokenHasher.GeneratedToken generated = tokenHasher.generateToken();
        CiIntegrationCredentialEntity replacement = new CiIntegrationCredentialEntity(
                orgId,
                integration.getId(),
                generated.publicCredentialId(),
                newLabel,
                generated.tokenHashHex(),
                writeJson(preservedScopes),
                now.plus(remainingOrDefaultDays, ChronoUnit.DAYS),
                principal.getEmail(),
                now
        );
        replacement = credentialRepository.saveAndFlush(replacement);
        Project project = projectRepository.findByIdAndOrganizationId(integration.getProjectId(), orgId).orElse(null);

        auditService.record(
                orgId, principal.getUserId(), principal.getEmail(), replacement.getId(),
                "CI_CREDENTIAL_ROTATED",
                "/api/v1/integrations/" + integrationId + "/credentials/" + credentialId + "/rotate",
                project != null ? project.getName() : "-",
                AuditResult.SUCCESS, clientIp,
                Map.of("revokedCredentialId", existing.getPublicCredentialId(),
                        "newCredentialId", replacement.getPublicCredentialId())
        );

        return new IntegrationDtos.GeneratedCredentialResponseDto(
                toDto(replacement),
                generated.plaintextToken(),
                "Previous credential " + existing.getPublicCredentialId()
                        + " has been immediately revoked. Store this replacement token securely."
        );
    }

    @Transactional
    public IntegrationDtos.IntegrationCredentialDto revokeCredential(
            DeployShieldPrincipal principal,
            UUID integrationId,
            UUID credentialId,
            String clientIp
    ) {
        UUID orgId = principal.getOrganizationId();
        CiIntegrationEntity integration = integrationRepository.findByIdAndOrganizationId(integrationId, orgId)
                .orElseThrow(() -> new ResourceNotFoundException("CI integration not found."));
        CiIntegrationCredentialEntity cred = credentialRepository
                .findByIdAndIntegrationIdAndOrganizationId(credentialId, integrationId, orgId)
                .orElseThrow(() -> new ResourceNotFoundException("CI credential not found."));

        Instant now = clock.instant();
        if (cred.getStatus() != CredentialStatus.REVOKED) {
            cred.setStatus(CredentialStatus.REVOKED);
            cred.setRevokedAt(now);
            cred.setRevokedByEmail(principal.getEmail());
            cred.setUpdatedAt(now);
            cred = credentialRepository.saveAndFlush(cred);
        }
        Project project = projectRepository.findByIdAndOrganizationId(integration.getProjectId(), orgId).orElse(null);

        auditService.record(
                orgId, principal.getUserId(), principal.getEmail(), cred.getId(),
                "CI_CREDENTIAL_REVOKED",
                "/api/v1/integrations/" + integrationId + "/credentials/" + credentialId + "/revoke",
                project != null ? project.getName() : "-",
                AuditResult.SUCCESS, clientIp,
                Map.of("publicCredentialId", cred.getPublicCredentialId())
        );
        notificationService.notifyProjectStakeholders(
                orgId,
                integration.getProjectId(),
                "CI credential revoked",
                Severity.MEDIUM,
                "Machine credential '" + cred.getLabel() + "' (" + cred.getPublicCredentialId()
                        + ") was revoked by " + principal.getEmail() + "."
        );
        return toDto(cred);
    }

    private int resolveExpiryDays(Integer requestedDays) {
        int max = integrationProperties.maxCredentialLifetimeDays();
        if (requestedDays == null) {
            return Math.min(integrationProperties.defaultCredentialLifetimeDays(), max);
        }
        if (requestedDays < 1 || requestedDays > max) {
            throw new BadRequestException("INVALID_EXPIRY",
                    "Credential expiry must be between 1 and " + max + " days.");
        }
        return requestedDays;
    }

    private List<String> normalizeScopes(List<String> requested) {
        if (requested == null || requested.isEmpty()) {
            return List.of(
                    MachineScope.PIPELINE_TRIGGER.getValue(),
                    MachineScope.PIPELINE_READ.getValue(),
                    MachineScope.GATE_READ.getValue()
            );
        }
        Set<String> out = new LinkedHashSet<>();
        for (String item : requested) {
            if (item == null || item.isBlank()) continue;
            try {
                out.add(MachineScope.fromString(item).getValue());
            } catch (IllegalArgumentException ex) {
                throw new BadRequestException("INVALID_MACHINE_SCOPE", ex.getMessage());
            }
        }
        if (out.isEmpty()) {
            throw new BadRequestException("INVALID_MACHINE_SCOPE", "At least one valid machine scope is required.");
        }
        return List.copyOf(out);
    }

    private static String normalizeLabel(String raw) {
        if (raw == null || raw.isBlank()) {
            return "GitHub Actions Source Gate";
        }
        String clean = SecretRedactor.redactText(raw.trim());
        if (clean.length() < 3 || clean.length() > 120) {
            throw new BadRequestException("VALIDATION_ERROR", "Credential label must be 3-120 characters.");
        }
        return clean;
    }

    private String writeJson(List<String> values) {
        try {
            return objectMapper.writeValueAsString(values);
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to serialize credential scopes.", ex);
        }
    }

    private static List<String> parseScopes(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            return STATIC_MAPPER.readValue(json, new TypeReference<>() {});
        } catch (Exception ex) {
            return List.of();
        }
    }

    private static String truncate(String val, int max) {
        return val.length() <= max ? val : val.substring(0, max);
    }

    public static IntegrationDtos.IntegrationCredentialDto toDto(CiIntegrationCredentialEntity c) {
        return new IntegrationDtos.IntegrationCredentialDto(
                c.getId().toString(),
                c.getIntegrationId().toString(),
                c.getPublicCredentialId(),
                c.getLabel(),
                parseScopes(c.getAllowedScopesJson()),
                c.getStatus().name(),
                c.getExpiresAt().toString(),
                c.getLastUsedAt() != null ? c.getLastUsedAt().toString() : null,
                c.getRevokedAt() != null ? c.getRevokedAt().toString() : null,
                c.getCreatedByEmail(),
                c.getCreatedAt().toString()
        );
    }
}
