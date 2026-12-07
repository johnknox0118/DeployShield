package com.deployshield.policy;

import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.graph.SecurityGraphSnapshotEntity;
import com.deployshield.graph.SecurityGraphSnapshotRepository;
import com.deployshield.project.ProjectRepository;
import com.deployshield.project.ProjectSource;
import com.deployshield.project.ProjectSourceRepository;
import com.deployshield.risk.RiskEvaluationRunEntity;
import com.deployshield.risk.RiskEvaluationRunRepository;
import com.deployshield.scanner.Scan;
import com.deployshield.scanner.ScanLifecycleState;
import com.deployshield.scanner.ScanRepository;
import java.time.Clock;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Manages immutable deployment candidate identities bound strictly to organization, project,
 * source revision/checksum, environment, and scan ID. Never fabricates container image digests.
 */
@Service
public class DeploymentCandidateService {

    private final DeploymentCandidateRepository candidateRepository;
    private final ProjectRepository projectRepository;
    private final ScanRepository scanRepository;
    private final ProjectSourceRepository sourceRepository;
    private final RiskEvaluationRunRepository riskRunRepository;
    private final SecurityGraphSnapshotRepository graphSnapshotRepository;
    private final Clock clock;

    public DeploymentCandidateService(
            DeploymentCandidateRepository candidateRepository,
            ProjectRepository projectRepository,
            ScanRepository scanRepository,
            ProjectSourceRepository sourceRepository,
            RiskEvaluationRunRepository riskRunRepository,
            SecurityGraphSnapshotRepository graphSnapshotRepository,
            Clock clock
    ) {
        this.candidateRepository = candidateRepository;
        this.projectRepository = projectRepository;
        this.scanRepository = scanRepository;
        this.sourceRepository = sourceRepository;
        this.riskRunRepository = riskRunRepository;
        this.graphSnapshotRepository = graphSnapshotRepository;
        this.clock = clock;
    }

    @Transactional
    public DeploymentCandidateEntity createCandidate(
            DeployShieldPrincipal principal,
            UUID projectId,
            PolicyDtos.CreateCandidateRequest req
    ) {
        projectRepository.findByIdAndOrganizationId(projectId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));

        List<Scan> scans = scanRepository.findAllByProjectIdAndOrganizationIdOrderByStartedAtDesc(projectId, principal.getOrganizationId());
        if (scans.isEmpty()) {
            throw new BadRequestException("NO_SCAN_AVAILABLE", "At least one scan is required before registering a deployment candidate.");
        }
        Scan scan = req != null && req.scanId() != null
                ? scans.stream().filter(s -> s.getId().equals(req.scanId())).findFirst()
                        .orElseThrow(() -> new ResourceNotFoundException("Scan does not belong to project."))
                : scans.stream().filter(s -> s.getLifecycleState() == ScanLifecycleState.COMPLETED).findFirst()
                        .orElse(scans.get(0));

        ProjectSource source = scan.getSourceId() != null
                ? sourceRepository.findByIdAndProjectId(scan.getSourceId(), projectId).orElse(null)
                : null;

        String env = SecurityPolicyService.normalizeEnvScope(
                req != null && req.environment() != null ? req.environment() : scan.getEnvironment().name());
        if ("ALL".equals(env)) env = "PRODUCTION";

        String commit = (req != null && req.gitCommitSha() != null && !req.gitCommitSha().isBlank())
                ? req.gitCommitSha().trim()
                : (source != null ? source.getCommitSha() : null);
        String imgDigest = (req != null && req.imageDigest() != null && !req.imageDigest().isBlank())
                ? req.imageDigest().trim()
                : null; // Never invent image digests

        UUID riskRunId = riskRunRepository.findFirstByScanIdAndOrganizationIdOrderByCreatedAtDesc(scan.getId(), principal.getOrganizationId())
                .map(RiskEvaluationRunEntity::getId).orElse(null);
        UUID graphId = graphSnapshotRepository.findFirstByScanIdAndOrganizationIdOrderByGeneratedAtDesc(scan.getId(), principal.getOrganizationId())
                .map(SecurityGraphSnapshotEntity::getId).orElse(null);

        String sourceLabel = source != null ? source.getLabel() : ("Scan " + scan.getId().toString().substring(0, 8));
        String checksum = source != null ? source.getSha256Digest() : null;

        return candidateRepository.save(new DeploymentCandidateEntity(
                principal.getOrganizationId(), projectId, scan.getSourceId(), scan.getId(),
                sourceLabel, checksum, commit, imgDigest, env, riskRunId, graphId,
                principal.getEmail(), clock.instant()
        ));
    }

    @Transactional(readOnly = true)
    public List<PolicyDtos.DeploymentCandidateDto> listCandidates(UUID organizationId, UUID projectId) {
        projectRepository.findByIdAndOrganizationId(projectId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
        return candidateRepository.findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(projectId, organizationId).stream()
                .map(this::toDto)
                .toList();
    }

    public PolicyDtos.DeploymentCandidateDto toDto(DeploymentCandidateEntity c) {
        return new PolicyDtos.DeploymentCandidateDto(
                c.getId().toString(), c.getProjectId().toString(),
                c.getSourceId() != null ? c.getSourceId().toString() : null,
                c.getScanId().toString(), c.getSourceLabel(), c.getSourceChecksum(),
                c.getGitCommitSha(), c.getImageDigest(), c.getArtifactType(),
                c.getEnvironment(),
                c.getRiskRunId() != null ? c.getRiskRunId().toString() : null,
                c.getGraphSnapshotId() != null ? c.getGraphSnapshotId().toString() : null,
                c.getCreatedByEmail(), c.getCreatedAt().toString()
        );
    }
}
