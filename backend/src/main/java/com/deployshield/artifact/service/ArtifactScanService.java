package com.deployshield.artifact.service;

import com.deployshield.artifact.dto.ArtifactDtos;
import com.deployshield.artifact.model.*;
import com.deployshield.artifact.oci.OciReferenceParser;
import com.deployshield.artifact.repository.*;
import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.common.ServiceBusyException;
import com.deployshield.config.ArtifactProperties;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class ArtifactScanService {

    private static final EnumSet<ArtifactScanStatus> ACTIVE_STATES = EnumSet.of(
            ArtifactScanStatus.QUEUED,
            ArtifactScanStatus.ACQUIRING,
            ArtifactScanStatus.VERIFYING,
            ArtifactScanStatus.SCANNING,
            ArtifactScanStatus.ANALYZING
    );

    private final ContainerArtifactRepository artifactRepository;
    private final ArtifactRegistryRepository registryRepository;
    private final ArtifactScanJobRepository scanJobRepository;
    private final ArtifactFindingRepository findingRepository;
    private final ArtifactSbomRecordRepository sbomRecordRepository;
    private final ArtifactRiskAssessmentRepository riskAssessmentRepository;
    private final ProjectRepository projectRepository;
    private final ArtifactProperties artifactProperties;
    private final ArtifactScanWorker scanWorker;
    private final AuditService auditService;
    private final TransactionTemplate txTemplate;
    private final ExecutorService executorService = Executors.newVirtualThreadPerTaskExecutor();

    public ArtifactScanService(
            ContainerArtifactRepository artifactRepository,
            ArtifactRegistryRepository registryRepository,
            ArtifactScanJobRepository scanJobRepository,
            ArtifactFindingRepository findingRepository,
            ArtifactSbomRecordRepository sbomRecordRepository,
            ArtifactRiskAssessmentRepository riskAssessmentRepository,
            ProjectRepository projectRepository,
            ArtifactProperties artifactProperties,
            ArtifactScanWorker scanWorker,
            AuditService auditService,
            PlatformTransactionManager txManager
    ) {
        this.artifactRepository = artifactRepository;
        this.registryRepository = registryRepository;
        this.scanJobRepository = scanJobRepository;
        this.findingRepository = findingRepository;
        this.sbomRecordRepository = sbomRecordRepository;
        this.riskAssessmentRepository = riskAssessmentRepository;
        this.projectRepository = projectRepository;
        this.artifactProperties = artifactProperties;
        this.scanWorker = scanWorker;
        this.auditService = auditService;
        this.txTemplate = new TransactionTemplate(txManager);
    }

    @Transactional(readOnly = true)
    public List<ArtifactDtos.ArtifactDto> listOrganizationArtifacts(UUID organizationId) {
        return artifactRepository.findAllByOrganizationIdOrderByCreatedAtDesc(organizationId)
                .stream().map(ArtifactDtos.ArtifactDto::from).toList();
    }

    @Transactional(readOnly = true)
    public List<ArtifactDtos.ArtifactDto> listProjectArtifacts(UUID organizationId, UUID projectId) {
        return artifactRepository.findAllByOrganizationIdAndProjectIdOrderByCreatedAtDesc(organizationId, projectId)
                .stream().map(ArtifactDtos.ArtifactDto::from).toList();
    }

    @Transactional(readOnly = true)
    public ContainerArtifactEntity requireArtifact(UUID organizationId, UUID artifactId) {
        return artifactRepository.findByIdAndOrganizationId(artifactId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Container artifact not found."));
    }

    @Transactional
    public ArtifactDtos.ArtifactDto registerArtifact(
            UUID organizationId,
            UUID projectId,
            ArtifactDtos.RegisterArtifactRequest request,
            String actorEmail,
            String sourceIp
    ) {
        Project project = projectRepository.findByIdAndOrganizationId(projectId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
        OciReferenceParser.ParsedOciRef ref = OciReferenceParser.parse(request.imageReference());

        UUID resolvedRegistryId = request.registryId();
        if (resolvedRegistryId != null) {
            registryRepository.findByIdAndOrganizationId(resolvedRegistryId, organizationId)
                    .orElseThrow(() -> new BadRequestException("REGISTRY_NOT_FOUND", "Referenced registry does not exist."));
        } else {
            resolvedRegistryId = registryRepository
                    .findFirstByOrganizationIdAndRegistryHostAndStatus(organizationId, ref.registryHost(), RegistryStatus.ACTIVE)
                    .map(ArtifactRegistryEntity::getId)
                    .orElse(null);
        }

        ContainerArtifactEntity artifact = new ContainerArtifactEntity();
        artifact.setOrganizationId(organizationId);
        artifact.setProjectId(project.getId());
        artifact.setRegistryId(resolvedRegistryId);
        artifact.setPipelineExecutionId(request.pipelineExecutionId());
        artifact.setSourceId(request.sourceId());
        artifact.setSourceScanId(request.sourceScanId());
        artifact.setRegistryHost(ref.registryHost());
        artifact.setRepositoryName(ref.repositoryName());
        artifact.setRequestedTag(ref.requestedTag());
        artifact.setRequestedRef(ref.originalReference());
        artifact.setSourceCommitSha(request.sourceCommitSha() != null ? request.sourceCommitSha().trim() : null);
        artifact.setSourceRepoUrl(request.sourceRepoUrl() != null ? request.sourceRepoUrl().trim() : null);
        if (ref.digestPinned()) {
            artifact.setManifestDigest(ref.explicitDigest());
            artifact.setDigestAlgorithm("SHA-256");
            artifact.setImmutableReference(ref.immutableRefOrNull(ref.explicitDigest()));
            artifact.setDigestVerificationStatus(DigestVerificationStatus.PENDING);
        } else {
            artifact.setDigestVerificationStatus(DigestVerificationStatus.TAG_ONLY_UNPINNED);
            artifact.setVerificationError("Tag reference without explicit @sha256 digest pin; must verify via scan before authorization.");
        }
        artifact.setCreatedByEmail(actorEmail);
        artifact = artifactRepository.saveAndFlush(artifact);

        auditService.record(organizationId, null, actorEmail, artifact.getId(),
                "ARTIFACT_REGISTERED", artifact.getRequestedRef(), project.getName(),
                AuditResult.SUCCESS, sourceIp, Map.of("digestPinned", ref.digestPinned()));
        return ArtifactDtos.ArtifactDto.from(artifact);
    }

    public ArtifactDtos.ArtifactScanDto triggerScan(
            UUID organizationId,
            UUID artifactId,
            String actorEmail,
            String sourceIp
    ) {
        ArtifactScanJobEntity saved = txTemplate.execute(status -> {
            ContainerArtifactEntity artifact = requireArtifact(organizationId, artifactId);
            long activeCount = scanJobRepository.countByStatusIn(ACTIVE_STATES);
            if (activeCount >= artifactProperties.maxConcurrentScans() + artifactProperties.maxQueueSize()) {
                throw new ServiceBusyException("ARTIFACT_SCAN_QUEUE_FULL", "Artifact scanner queue is full; retry shortly.");
            }

            ArtifactScanJobEntity job = new ArtifactScanJobEntity();
            job.setOrganizationId(organizationId);
            job.setProjectId(artifact.getProjectId());
            job.setArtifactId(artifact.getId());
            job.setStatus(ArtifactScanStatus.QUEUED);
            job.setTriggeredByEmail(actorEmail);
            return scanJobRepository.saveAndFlush(job);
        });
        if (saved == null) {
            throw new IllegalStateException("Failed to create artifact scan job.");
        }

        UUID jobId = saved.getId();
        ContainerArtifactEntity art = requireArtifact(organizationId, artifactId);
        auditService.record(organizationId, null, actorEmail, art.getId(),
                "ARTIFACT_SCAN_STARTED", art.getRequestedRef(), art.getRepositoryName(),
                AuditResult.SUCCESS, sourceIp, Map.of("scanJobId", jobId.toString()));

        executorService.submit(() -> scanWorker.executeScanJob(jobId));
        return ArtifactDtos.ArtifactScanDto.from(saved);
    }

    @Transactional
    public ArtifactDtos.ArtifactScanDto cancelScan(
            UUID organizationId,
            UUID artifactId,
            UUID scanJobId
    ) {
        ArtifactScanJobEntity job = scanJobRepository.findByIdAndOrganizationId(scanJobId, organizationId)
                .filter(j -> j.getArtifactId().equals(artifactId))
                .orElseThrow(() -> new ResourceNotFoundException("Artifact scan job not found."));
        job.setCancelRequested(true);
        if (job.getStatus() == ArtifactScanStatus.QUEUED) {
            job.setStatus(ArtifactScanStatus.CANCELLED);
        }
        return ArtifactDtos.ArtifactScanDto.from(scanJobRepository.saveAndFlush(job));
    }

    @Transactional(readOnly = true)
    public List<ArtifactDtos.ArtifactScanDto> listScans(UUID organizationId, UUID artifactId) {
        requireArtifact(organizationId, artifactId);
        return scanJobRepository.findAllByArtifactIdOrderByQueuedAtDesc(artifactId)
                .stream().map(ArtifactDtos.ArtifactScanDto::from).toList();
    }

    @Transactional(readOnly = true)
    public List<ArtifactDtos.ArtifactFindingDto> listFindings(UUID organizationId, UUID artifactId) {
        requireArtifact(organizationId, artifactId);
        return scanJobRepository.findFirstByArtifactIdAndStatusOrderByCompletedAtDesc(artifactId, ArtifactScanStatus.COMPLETED)
                .map(job -> findingRepository.findAllByArtifactScanIdOrderBySeverityAsc(job.getId())
                        .stream().map(ArtifactDtos.ArtifactFindingDto::from).toList())
                .orElse(List.of());
    }

    @Transactional(readOnly = true)
    public ArtifactSbomRecordEntity getLatestSbom(UUID organizationId, UUID artifactId) {
        requireArtifact(organizationId, artifactId);
        return sbomRecordRepository.findFirstByArtifactIdOrderByGeneratedAtDesc(artifactId)
                .orElseThrow(() -> new ResourceNotFoundException("Container image SBOM not found."));
    }

    @Transactional(readOnly = true)
    public ArtifactRiskAssessmentEntity getLatestRisk(UUID organizationId, UUID artifactId) {
        requireArtifact(organizationId, artifactId);
        return riskAssessmentRepository.findFirstByArtifactIdOrderByAssessedAtDesc(artifactId)
                .orElseThrow(() -> new ResourceNotFoundException("Artifact risk assessment not found."));
    }
}
