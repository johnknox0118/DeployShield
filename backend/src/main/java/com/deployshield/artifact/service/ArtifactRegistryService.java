package com.deployshield.artifact.service;

import com.deployshield.artifact.dto.ArtifactDtos;
import com.deployshield.artifact.model.ArtifactRegistryEntity;
import com.deployshield.artifact.model.RegistryAuthMode;
import com.deployshield.artifact.model.RegistryConnectivityStatus;
import com.deployshield.artifact.model.RegistryStatus;
import com.deployshield.artifact.oci.OciRegistryClient;
import com.deployshield.artifact.repository.ArtifactRegistryRepository;
import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ConflictException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.integration.security.WebhookSecretCryptoService;
import java.net.URI;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class ArtifactRegistryService {

    private final ArtifactRegistryRepository registryRepository;
    private final OciRegistryClient ociRegistryClient;
    private final WebhookSecretCryptoService cryptoService;
    private final AuditService auditService;

    public ArtifactRegistryService(
            ArtifactRegistryRepository registryRepository,
            OciRegistryClient ociRegistryClient,
            WebhookSecretCryptoService cryptoService,
            AuditService auditService
    ) {
        this.registryRepository = registryRepository;
        this.ociRegistryClient = ociRegistryClient;
        this.cryptoService = cryptoService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public List<ArtifactDtos.RegistryDto> listRegistries(UUID organizationId) {
        return registryRepository.findAllByOrganizationIdOrderByCreatedAtDesc(organizationId)
                .stream()
                .map(ArtifactDtos.RegistryDto::from)
                .toList();
    }

    @Transactional
    public ArtifactDtos.RegistryDto createRegistry(
            DeployShieldPrincipal principal,
            ArtifactDtos.CreateRegistryRequest request,
            String sourceIp
    ) {
        if (registryRepository.existsByOrganizationIdAndNameIgnoreCase(principal.getOrganizationId(), request.name().trim())) {
            throw new ConflictException("REGISTRY_NAME_EXISTS", "A container registry with that name already exists.");
        }
        URI uri;
        try {
            uri = URI.create(request.baseUrl().trim());
        } catch (Exception ex) {
            throw new BadRequestException("INVALID_REGISTRY_URL", "Malformed registry URL.");
        }
        if (uri.getHost() == null || uri.getHost().isBlank()) {
            throw new BadRequestException("INVALID_REGISTRY_URL", "Registry URL must contain a hostname.");
        }
        String hostPort = uri.getPort() > 0
                ? uri.getHost().toLowerCase(Locale.ROOT) + ":" + uri.getPort()
                : uri.getHost().toLowerCase(Locale.ROOT);

        ArtifactRegistryEntity entity = new ArtifactRegistryEntity();
        entity.setOrganizationId(principal.getOrganizationId());
        entity.setName(request.name().trim());
        entity.setRegistryHost(hostPort);
        entity.setRegistryType(request.registryType());
        entity.setBaseUrl(request.baseUrl().trim().replaceAll("/+$", ""));
        entity.setTlsVerify(request.tlsVerify() == null || request.tlsVerify());
        entity.setAllowPrivateNetwork(Boolean.TRUE.equals(request.allowPrivateNetwork()));
        entity.setCaCertificatePem(request.caCertificatePem() != null && !request.caCertificatePem().isBlank()
                ? request.caCertificatePem().trim() : null);
        entity.setAuthMode(request.authMode() != null ? request.authMode() : RegistryAuthMode.ANONYMOUS);
        if (request.username() != null && !request.username().isBlank()) {
            entity.setEncryptedUsername(cryptoService.encrypt(request.username().trim()));
        }
        if (request.secret() != null && !request.secret().isBlank()) {
            entity.setEncryptedSecret(cryptoService.encrypt(request.secret().trim()));
        }
        entity.setStatus(RegistryStatus.ACTIVE);
        entity.setCreatedByEmail(principal.getEmail());

        try {
            ociRegistryClient.validateRegistryTarget(entity);
        } catch (OciRegistryClient.RegistryAccessException ex) {
            throw new BadRequestException(ex.getErrorCode(), ex.getMessage());
        }

        entity = registryRepository.saveAndFlush(entity);
        auditService.record(
                principal.getOrganizationId(),
                principal.getUserId(),
                principal.getEmail(),
                entity.getId(),
                "ARTIFACT_REGISTRY_CREATED",
                entity.getRegistryHost(),
                "-",
                AuditResult.SUCCESS,
                sourceIp,
                null
        );
        return ArtifactDtos.RegistryDto.from(entity);
    }

    @Transactional
    public ArtifactDtos.RegistryDto testConnectivity(
            DeployShieldPrincipal principal,
            UUID registryId,
            String sourceIp
    ) {
        ArtifactRegistryEntity entity = registryRepository.findByIdAndOrganizationId(registryId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Container registry not found."));
        OciRegistryClient.RegistryProbeResult probe = ociRegistryClient.probeConnectivity(entity);
        entity.setConnectivityStatus(probe.reachable() ? RegistryConnectivityStatus.VERIFIED : RegistryConnectivityStatus.FAILED);
        entity.setConnectivityMessage(probe.message().length() > 290 ? probe.message().substring(0, 290) : probe.message());
        entity.setLastVerifiedAt(Instant.now());
        entity = registryRepository.saveAndFlush(entity);

        auditService.record(
                principal.getOrganizationId(),
                principal.getUserId(),
                principal.getEmail(),
                entity.getId(),
                "ARTIFACT_REGISTRY_TESTED",
                entity.getRegistryHost(),
                "-",
                probe.reachable() ? AuditResult.SUCCESS : AuditResult.DENIED,
                sourceIp,
                null
        );
        return ArtifactDtos.RegistryDto.from(entity);
    }

    @Transactional
    public void deleteRegistry(DeployShieldPrincipal principal, UUID registryId, String sourceIp) {
        ArtifactRegistryEntity entity = registryRepository.findByIdAndOrganizationId(registryId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Container registry not found."));
        registryRepository.delete(entity);
        auditService.record(
                principal.getOrganizationId(),
                principal.getUserId(),
                principal.getEmail(),
                registryId,
                "ARTIFACT_REGISTRY_DELETED",
                entity.getRegistryHost(),
                "-",
                AuditResult.SUCCESS,
                sourceIp,
                null
        );
    }
}
