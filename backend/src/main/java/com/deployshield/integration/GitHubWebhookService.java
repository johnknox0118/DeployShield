package com.deployshield.integration;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.finding.SecretRedactor;
import com.deployshield.finding.Severity;
import com.deployshield.integration.dto.IntegrationDtos;
import com.deployshield.integration.provider.ConnectivityStatus;
import com.deployshield.integration.provider.IntegrationStatus;
import com.deployshield.integration.provider.WebhookDeliveryStatus;
import com.deployshield.integration.security.WebhookSecretCryptoService;
import com.deployshield.integration.security.WebhookSignatureVerifier;
import com.deployshield.notification.NotificationService;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Manages webhook secrets (encrypted at rest) and handles verified GitHub webhooks:
 * 1. Constant-time X-Hub-Signature-256 verification over exact raw bytes BEFORE parsing
 * 2. Persistent delivery ID deduplication (replay prevention)
 * 3. Canonical repository identity validation + ignoring untrusted clone URLs from payloads
 * 4. Branch/environment policy enforcement
 */
@Service
public class GitHubWebhookService {

    private static final String ZERO_COMMIT = "0000000000000000000000000000000000000000";

    private final CiIntegrationRepository integrationRepository;
    private final CiIntegrationService integrationService;
    private final CiWebhookConfigRepository webhookConfigRepository;
    private final CiWebhookDeliveryRepository deliveryRepository;
    private final PipelineOrchestrationService orchestrationService;
    private final WebhookSecretCryptoService cryptoService;
    private final WebhookSignatureVerifier signatureVerifier;
    private final ProjectRepository projectRepository;
    private final NotificationService notificationService;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;
    private final Clock clock;

    public GitHubWebhookService(
            CiIntegrationRepository integrationRepository,
            CiIntegrationService integrationService,
            CiWebhookConfigRepository webhookConfigRepository,
            CiWebhookDeliveryRepository deliveryRepository,
            PipelineOrchestrationService orchestrationService,
            WebhookSecretCryptoService cryptoService,
            WebhookSignatureVerifier signatureVerifier,
            ProjectRepository projectRepository,
            NotificationService notificationService,
            AuditService auditService,
            ObjectMapper objectMapper,
            Clock clock
    ) {
        this.integrationRepository = integrationRepository;
        this.integrationService = integrationService;
        this.webhookConfigRepository = webhookConfigRepository;
        this.deliveryRepository = deliveryRepository;
        this.orchestrationService = orchestrationService;
        this.cryptoService = cryptoService;
        this.signatureVerifier = signatureVerifier;
        this.projectRepository = projectRepository;
        this.notificationService = notificationService;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
        this.clock = clock;
    }

    @Transactional
    public IntegrationDtos.WebhookConfigSummaryDto configureSecret(
            DeployShieldPrincipal principal,
            UUID integrationId,
            IntegrationDtos.WebhookSecretRequest req,
            String clientIp
    ) {
        UUID orgId = principal.getOrganizationId();
        CiIntegrationEntity integration = integrationRepository.findByIdAndOrganizationId(integrationId, orgId)
                .orElseThrow(() -> new ResourceNotFoundException("CI integration not found."));
        String secret = req != null ? req.secret() : null;
        if (secret == null || secret.trim().length() < 16 || secret.trim().length() > 256) {
            throw new BadRequestException("INVALID_WEBHOOK_SECRET",
                    "Webhook secret must be between 16 and 256 characters.");
        }

        Instant now = clock.instant();
        String encrypted = cryptoService.encrypt(secret.trim());
        CiWebhookConfigEntity cfg = webhookConfigRepository.findByIntegrationIdAndOrganizationId(integrationId, orgId)
                .orElse(null);
        if (cfg == null) {
            cfg = new CiWebhookConfigEntity(orgId, integrationId, integration.getProviderType(), encrypted, 1, now);
        } else {
            cfg.setEncryptedSecret(encrypted);
            cfg.setSecretVersion(cfg.getSecretVersion() + 1);
            cfg.setStatus("ACTIVE");
            cfg.setRotatedAt(now);
            cfg.setUpdatedAt(now);
        }
        cfg = webhookConfigRepository.saveAndFlush(cfg);
        Project project = projectRepository.findByIdAndOrganizationId(integration.getProjectId(), orgId).orElse(null);

        auditService.record(
                orgId, principal.getUserId(), principal.getEmail(), integrationId,
                "CI_WEBHOOK_SECRET_CONFIGURED", "/api/v1/integrations/" + integrationId + "/webhook-secret",
                project != null ? project.getName() : "-",
                AuditResult.SUCCESS, clientIp, Map.of("secretVersion", cfg.getSecretVersion())
        );
        return CiIntegrationService.toWebhookSummaryDto(cfg, integrationId);
    }

    @Transactional(readOnly = true)
    public List<IntegrationDtos.WebhookDeliveryDto> listDeliveries(
            DeployShieldPrincipal principal,
            UUID integrationId
    ) {
        UUID orgId = principal.getOrganizationId();
        integrationRepository.findByIdAndOrganizationId(integrationId, orgId)
                .orElseThrow(() -> new ResourceNotFoundException("CI integration not found."));
        return deliveryRepository.findAllByIntegrationIdAndOrganizationIdOrderByReceivedAtDesc(integrationId, orgId)
                .stream()
                .map(d -> new IntegrationDtos.WebhookDeliveryDto(
                        d.getId().toString(),
                        d.getIntegrationId().toString(),
                        d.getProviderDeliveryId(),
                        d.getEventType(),
                        d.getPayloadSha256(),
                        d.getRepositoryIdentity(),
                        d.getGitRef(),
                        d.getCommitSha(),
                        d.getProcessingStatus().name(),
                        d.getSanitizedReason(),
                        d.getPipelineExecutionId() != null ? d.getPipelineExecutionId().toString() : null,
                        d.getReceivedAt().toString()
                ))
                .toList();
    }

    public Map<String, Object> processGitHubWebhook(
            UUID integrationId,
            String signatureHeader,
            String eventType,
            String deliveryId,
            byte[] rawBody,
            String clientIp
    ) {
        if (deliveryId == null || deliveryId.isBlank() || deliveryId.length() > 120) {
            throw new BadRequestException("MISSING_DELIVERY_ID", "X-GitHub-Delivery header is required.");
        }
        String cleanDeliveryId = deliveryId.trim();
        String safeEvent = eventType == null || eventType.isBlank() ? "unknown" : eventType.trim().toLowerCase(Locale.ROOT);
        String payloadSha256 = signatureVerifier.sha256PayloadHex(rawBody);

        CiIntegrationEntity integration = integrationRepository.findById(integrationId)
                .orElseThrow(() -> new ResourceNotFoundException("Integration endpoint not found."));
        CiWebhookConfigEntity webhookCfg = webhookConfigRepository.findByIntegrationId(integrationId).orElse(null);

        if (integration.getStatus() != IntegrationStatus.ACTIVE || webhookCfg == null
                || !"ACTIVE".equalsIgnoreCase(webhookCfg.getStatus())) {
            recordRejectedDelivery(integration, cleanDeliveryId, safeEvent, payloadSha256, null, null, null,
                    "Integration disabled or webhook secret not active.", clientIp);
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Webhook endpoint is inactive.");
        }

        // Verify raw HMAC BEFORE parsing JSON
        String plaintextSecret = cryptoService.decrypt(webhookCfg.getEncryptedSecret());
        if (!signatureVerifier.verifyGitHubSha256(plaintextSecret, rawBody, signatureHeader)) {
            recordRejectedDelivery(integration, cleanDeliveryId, safeEvent, payloadSha256, null, null, null,
                    "Invalid X-Hub-Signature-256 HMAC digest.", clientIp);
            checkRepeatedWebhookFailures(integration);
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid webhook signature.");
        }

        // Durable delivery deduplication check
        Optional<CiWebhookDeliveryEntity> existing = deliveryRepository
                .findByIntegrationIdAndProviderDeliveryId(integrationId, cleanDeliveryId);
        if (existing.isPresent()) {
            CiWebhookDeliveryEntity prior = existing.get();
            return Map.of(
                    "status", "DUPLICATE_IGNORED",
                    "deliveryId", cleanDeliveryId,
                    "pipelineExecutionId", prior.getPipelineExecutionId() != null ? prior.getPipelineExecutionId().toString() : ""
            );
        }

        JsonNode root;
        try {
            root = objectMapper.readTree(rawBody);
        } catch (Exception ex) {
            recordRejectedDelivery(integration, cleanDeliveryId, safeEvent, payloadSha256, null, null, null,
                    "Malformed JSON webhook payload.", clientIp);
            throw new BadRequestException("MALFORMED_WEBHOOK_JSON", "Malformed JSON webhook body.");
        }

        String repoIdentity = extractText(root.path("repository"), "full_name");
        if (repoIdentity != null) {
            repoIdentity = repoIdentity.trim().toLowerCase(Locale.ROOT);
        }

        if ("ping".equals(safeEvent)) {
            Instant now = clock.instant();
            integration.setConnectivityStatus(ConnectivityStatus.VERIFIED);
            integration.setConnectivityNote("GitHub webhook ping verified.");
            integration.setLastInteractionAt(now);
            integration.setUpdatedAt(now);
            integrationRepository.saveAndFlush(integration);
            deliveryRepository.saveAndFlush(new CiWebhookDeliveryEntity(
                    integration.getOrganizationId(), integration.getId(), cleanDeliveryId, "ping",
                    payloadSha256, repoIdentity, null, null, WebhookDeliveryStatus.PROCESSED,
                    "Verified GitHub ping event.", null, now
            ));
            auditService.record(
                    integration.getOrganizationId(), null, "github-webhook", integration.getId(),
                    "CI_WEBHOOK_PING_VERIFIED", "/api/v1/webhooks/github/" + integrationId,
                    integration.getCanonicalRepoIdentity(), AuditResult.SUCCESS, clientIp,
                    Map.of("deliveryId", cleanDeliveryId)
            );
            return Map.of("status", "VERIFIED_PING", "deliveryId", cleanDeliveryId);
        }

        if (!"push".equals(safeEvent)) {
            deliveryRepository.saveAndFlush(new CiWebhookDeliveryEntity(
                    integration.getOrganizationId(), integration.getId(), cleanDeliveryId, safeEvent,
                    payloadSha256, repoIdentity, null, null, WebhookDeliveryStatus.IGNORED,
                    "Ignored non-push event type '" + safeEvent + "'.", null, clock.instant()
            ));
            return Map.of("status", "IGNORED_EVENT", "eventType", safeEvent);
        }

        if (repoIdentity == null || !repoIdentity.equals(integration.getCanonicalRepoIdentity())) {
            recordRejectedDelivery(integration, cleanDeliveryId, safeEvent, payloadSha256, repoIdentity, null, null,
                    "Repository full_name mismatch against configured canonical repository.", clientIp);
            throw new BadRequestException("REPOSITORY_MISMATCH",
                    "Webhook payload repository identity does not match integration configuration.");
        }

        boolean deleted = root.path("deleted").asBoolean(false);
        String gitRef = extractText(root, "ref");
        String commitSha = extractText(root, "after");
        if (deleted || ZERO_COMMIT.equals(commitSha)) {
            deliveryRepository.saveAndFlush(new CiWebhookDeliveryEntity(
                    integration.getOrganizationId(), integration.getId(), cleanDeliveryId, safeEvent,
                    payloadSha256, repoIdentity, gitRef, commitSha, WebhookDeliveryStatus.IGNORED,
                    "Ignored branch/tag deletion event.", null, clock.instant()
            ));
            return Map.of("status", "IGNORED_DELETE", "deliveryId", cleanDeliveryId);
        }

        if (commitSha == null || !commitSha.trim().toLowerCase(Locale.ROOT).matches("^[0-9a-f]{40}$")) {
            recordRejectedDelivery(integration, cleanDeliveryId, safeEvent, payloadSha256, repoIdentity, gitRef, commitSha,
                    "Missing or malformed 40-hex 'after' commit SHA.", clientIp);
            throw new BadRequestException("INVALID_COMMIT_SHA", "Valid 40-hex commit SHA missing in push webhook.");
        }
        String cleanCommit = commitSha.trim().toLowerCase(Locale.ROOT);
        if (gitRef == null || !integrationService.isGitRefAllowed(integration, gitRef)) {
            deliveryRepository.saveAndFlush(new CiWebhookDeliveryEntity(
                    integration.getOrganizationId(), integration.getId(), cleanDeliveryId, safeEvent,
                    payloadSha256, repoIdentity, gitRef, cleanCommit, WebhookDeliveryStatus.IGNORED,
                    "Git ref '" + gitRef + "' not included in integration allowlist.", null, clock.instant()
            ));
            return Map.of("status", "IGNORED_REF", "deliveryId", cleanDeliveryId, "gitRef", gitRef != null ? gitRef : "");
        }

        String defaultEnv = integrationService.parseStringList(integration.getAllowedEnvironmentsJson())
                .stream().findFirst().orElse("PRODUCTION");
        String pusher = extractText(root.path("pusher"), "name");
        String triggeredBy = "webhook:" + (pusher != null && !pusher.isBlank() ? SecretRedactor.redactText(pusher) : "github");

        UUID executionId = orchestrationService.triggerFromWebhook(
                integration, cleanDeliveryId, gitRef.trim(), cleanCommit, defaultEnv, triggeredBy);

        deliveryRepository.saveAndFlush(new CiWebhookDeliveryEntity(
                integration.getOrganizationId(), integration.getId(), cleanDeliveryId, safeEvent,
                payloadSha256, repoIdentity, gitRef.trim(), cleanCommit, WebhookDeliveryStatus.PROCESSED,
                "Enqueued verified pipeline execution.", executionId, clock.instant()
        ));

        auditService.record(
                integration.getOrganizationId(), null, triggeredBy, executionId,
                "CI_WEBHOOK_PUSH_ACCEPTED", "/api/v1/webhooks/github/" + integrationId,
                repoIdentity, AuditResult.SUCCESS, clientIp,
                Map.of("deliveryId", cleanDeliveryId, "gitRef", gitRef.trim(), "commitSha", cleanCommit)
        );

        return Map.of(
                "status", "ACCEPTED",
                "deliveryId", cleanDeliveryId,
                "pipelineExecutionId", executionId.toString()
        );
    }

    private void recordRejectedDelivery(
            CiIntegrationEntity integration,
            String deliveryId,
            String eventType,
            String payloadSha256,
            String repo,
            String gitRef,
            String commitSha,
            String reason,
            String clientIp
    ) {
        String safeReason = SecretRedactor.redactText(reason);
        deliveryRepository.saveAndFlush(new CiWebhookDeliveryEntity(
                integration.getOrganizationId(),
                integration.getId(),
                deliveryId + ":" + UUID.randomUUID().toString().substring(0, 8),
                eventType,
                payloadSha256,
                repo,
                gitRef,
                commitSha,
                WebhookDeliveryStatus.REJECTED,
                safeReason,
                null,
                clock.instant()
        ));
        auditService.record(
                integration.getOrganizationId(), null, "github-webhook", integration.getId(),
                "CI_WEBHOOK_REJECTED", "/api/v1/webhooks/github/" + integration.getId(),
                integration.getCanonicalRepoIdentity(), AuditResult.DENIED, clientIp,
                Map.of("deliveryId", deliveryId, "reason", safeReason)
        );
    }

    private void checkRepeatedWebhookFailures(CiIntegrationEntity integration) {
        Instant windowStart = clock.instant().minus(15, ChronoUnit.MINUTES);
        long failures = deliveryRepository.countByIntegrationIdAndProcessingStatusInAndReceivedAtAfter(
                integration.getId(),
                List.of(WebhookDeliveryStatus.REJECTED),
                windowStart
        );
        if (failures == 3 || (failures > 3 && failures % 5 == 0)) {
            notificationService.notifyProjectStakeholders(
                    integration.getOrganizationId(),
                    integration.getProjectId(),
                    "Webhook verification failure",
                    Severity.HIGH,
                    "Detected " + failures + " rejected webhook deliveries on CI integration '"
                            + integration.getIntegrationName() + "' within 15 minutes."
            );
        }
    }

    private static String extractText(JsonNode node, String field) {
        if (node == null || node.isMissingNode() || !node.has(field) || node.get(field).isNull()) {
            return null;
        }
        return node.get(field).asText(null);
    }
}
