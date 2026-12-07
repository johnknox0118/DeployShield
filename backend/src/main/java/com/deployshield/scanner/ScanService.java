package com.deployshield.scanner;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ConflictException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.common.ServiceBusyException;
import com.deployshield.config.ScannerProperties;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.project.ProjectSource;
import com.deployshield.project.ProjectSourceRepository;
import com.deployshield.project.SourceLifecycleState;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

@Service
public class ScanService {

    private static final Map<String, String> SUPPORTED_SCANNERS = Map.of(
            "vulnerabilities", "Vulnerabilities",
            "misconfigurations", "Misconfigurations",
            "secrets", "Secrets",
            "sbom", "SBOM"
    );

    private final ScanRepository scanRepository;
    private final ProjectRepository projectRepository;
    private final ProjectSourceRepository projectSourceRepository;
    private final UserRepository userRepository;
    private final ScannerProperties scannerProperties;
    private final ScannerHealthService scannerHealthService;
    private final ScanJobDispatcher scanJobDispatcher;
    private final ScanCancellationService cancellationService;
    private final ScanEventService scanEventService;
    private final AuditService auditService;
    private final TransactionTemplate txTemplate;

    public ScanService(
            ScanRepository scanRepository,
            ProjectRepository projectRepository,
            ProjectSourceRepository projectSourceRepository,
            UserRepository userRepository,
            ScannerProperties scannerProperties,
            ScannerHealthService scannerHealthService,
            ScanJobDispatcher scanJobDispatcher,
            ScanCancellationService cancellationService,
            ScanEventService scanEventService,
            AuditService auditService,
            PlatformTransactionManager transactionManager
    ) {
        this.scanRepository = scanRepository;
        this.projectRepository = projectRepository;
        this.projectSourceRepository = projectSourceRepository;
        this.userRepository = userRepository;
        this.scannerProperties = scannerProperties;
        this.scannerHealthService = scannerHealthService;
        this.scanJobDispatcher = scanJobDispatcher;
        this.cancellationService = cancellationService;
        this.scanEventService = scanEventService;
        this.auditService = auditService;
        this.txTemplate = new TransactionTemplate(transactionManager);
    }

    public StartScanResponseDto startScan(DeployShieldPrincipal principal, StartScanRequest req, String clientIp) {
        List<String> normalizedScanners = normalizeScanners(req.scanners());
        String scannersCsv = String.join(",", normalizedScanners);
        String policyProfile = (req.policyProfile() == null || req.policyProfile().isBlank())
                ? req.environment().getLabel()
                : req.policyProfile().trim();

        boolean needsTrivy = normalizedScanners.stream()
                .anyMatch(s -> s.equals("Vulnerabilities") || s.equals("Misconfigurations") || s.equals("Secrets") || s.equals("SBOM"));
        if (needsTrivy && !scannerHealthService.isTrivyReadyForScan()) {
            throw new ScannerUnavailableException(
                    "SCANNER_UNAVAILABLE",
                    "Security scanner worker or vulnerability DB cache is unavailable."
            );
        }

        UUID scanId = txTemplate.execute(status -> {
            Project project = projectRepository.findByIdAndOrganizationId(req.projectId(), principal.getOrganizationId())
                    .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
            ProjectSource source = projectSourceRepository
                    .findOwnedSource(req.sourceId(), project.getId(), principal.getOrganizationId())
                    .orElseThrow(() -> new BadRequestException("INVALID_SOURCE", "Selected source does not belong to this project."));
            if (source.getLifecycleState() != SourceLifecycleState.READY) {
                throw new BadRequestException("SOURCE_NOT_READY", "Selected source is not READY for scanning.");
            }

            List<ScanLifecycleState> activeStates = List.of(ScanLifecycleState.QUEUED, ScanLifecycleState.RUNNING);
            if (scanRepository.existsByProjectIdAndSourceIdAndScannersCsvAndLifecycleStateIn(
                    project.getId(), source.getId(), scannersCsv, activeStates)) {
                throw new ConflictException(
                        "DUPLICATE_SCAN_ACTIVE",
                        "An identical scan for this project and source is already queued or running."
                );
            }

            long queuedAndRunning = scanRepository.countByLifecycleStateIn(activeStates);
            if (queuedAndRunning >= scannerProperties.maxQueueSize()) {
                throw new ServiceBusyException(
                        "SCAN_QUEUE_FULL",
                        "Scan queue is full. Please retry after active scans complete."
                );
            }

            User user = userRepository.findByIdAndOrganizationId(principal.getUserId(), principal.getOrganizationId())
                    .orElseThrow(() -> new ResourceNotFoundException("Authenticated user not found."));

            Scan created = new Scan(
                    project.getOrganization(),
                    project,
                    source,
                    user,
                    req.environment(),
                    policyProfile,
                    scannersCsv,
                    source.getSha256Digest()
            );
            Scan saved = scanRepository.saveAndFlush(created);
            return saved.getId();
        });

        if (scanId == null) {
            throw new IllegalStateException("Failed to enqueue scan job.");
        }

        auditService.record(
                principal.getOrganizationId(),
                principal.getUserId(),
                principal.getEmail(),
                scanId,
                "SCAN_REQUESTED",
                "/api/v1/scans",
                req.projectId().toString(),
                AuditResult.SUCCESS,
                clientIp,
                Map.of("sourceId", req.sourceId().toString(), "scanners", normalizedScanners)
        );

        scanJobDispatcher.enqueue(scanId);
        return new StartScanResponseDto(scanId.toString());
    }

    @Transactional(readOnly = true)
    public List<ScanSummaryDto> listScans(DeployShieldPrincipal principal, UUID projectId) {
        List<Scan> scans = projectId != null
                ? scanRepository.findAllByProjectIdAndOrganizationIdOrderByStartedAtDesc(projectId, principal.getOrganizationId())
                : scanRepository.findAllByOrganizationIdOrderByStartedAtDesc(principal.getOrganizationId());
        return scans.stream().map(ScanSummaryDto::from).toList();
    }

    @Transactional(readOnly = true)
    public ScanSummaryDto getScan(DeployShieldPrincipal principal, UUID scanId) {
        Scan scan = scanRepository.findByIdAndOrganizationId(scanId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Scan not found."));
        return ScanSummaryDto.from(scan);
    }

    public void cancelScan(DeployShieldPrincipal principal, UUID scanId, String clientIp) {
        ScanLifecycleState priorState = txTemplate.execute(status -> {
            Scan scan = scanRepository.findByIdAndOrganizationId(scanId, principal.getOrganizationId())
                    .orElseThrow(() -> new ResourceNotFoundException("Scan not found."));
            if (scan.getLifecycleState().isTerminal()) {
                return scan.getLifecycleState();
            }
            scan.setCancelRequested(true);
            if (scan.getLifecycleState() == ScanLifecycleState.QUEUED) {
                scan.transitionTo(ScanLifecycleState.CANCELLED);
                scan.setCurrentStage("Cancelled");
                scan.setCompletedAt(Instant.now());
                scan.setErrorCode("SCAN_CANCELLED");
                scan.setErrorMessage("Scan cancelled before execution started.");
            }
            scanRepository.saveAndFlush(scan);
            return ScanLifecycleState.RUNNING;
        });

        if (priorState != null && !priorState.isTerminal()) {
            cancellationService.requestCancellation(scanId);
            Scan latest = scanRepository.findById(scanId).orElse(null);
            if (latest != null && latest.getLifecycleState() == ScanLifecycleState.CANCELLED) {
                scanEventService.emit(scanId, principal.getOrganizationId(), ScanEventType.SCAN_CANCELLED,
                        "Cancelled", null, "Scan cancelled before execution started.", null);
            }
            auditService.record(
                    principal.getOrganizationId(),
                    principal.getUserId(),
                    principal.getEmail(),
                    scanId,
                    "SCAN_CANCELLED",
                    "/api/v1/scans/" + scanId + "/cancel",
                    "-",
                    AuditResult.SUCCESS,
                    clientIp,
                    Map.of("cancelRequested", true)
            );
        }
    }

    @Transactional(readOnly = true)
    public SseEmitter streamEvents(DeployShieldPrincipal principal, UUID scanId, Long lastEventId, String clientIp) {
        Scan scan = scanRepository.findById(scanId)
                .orElseThrow(() -> new ResourceNotFoundException("Scan not found."));
        if (!scan.getOrganizationId().equals(principal.getOrganizationId())) {
            auditService.record(
                    principal.getOrganizationId(),
                    principal.getUserId(),
                    principal.getEmail(),
                    scanId,
                    "SCAN_ACCESS_DENIED",
                    "/api/v1/scans/" + scanId + "/events",
                    "-",
                    AuditResult.DENIED,
                    clientIp,
                    Map.of("reason", "CROSS_ORGANIZATION_DENIED")
            );
            throw new ResourceNotFoundException("Scan not found.");
        }
        return scanEventService.subscribe(scanId, scan.getLifecycleState(), lastEventId);
    }

    public UUID startScheduledSourceScan(
            UUID organizationId,
            UUID projectId,
            com.deployshield.common.Environment env,
            String triggeredByEmail
    ) {
        if (!scannerHealthService.isTrivyReadyForScan()) {
            return null;
        }
        UUID scanId = txTemplate.execute(status -> {
            Project project = projectRepository.findByIdAndOrganizationId(projectId, organizationId).orElse(null);
            if (project == null) {
                return null;
            }
            ProjectSource readySource = projectSourceRepository.findAllByProjectIdOrderByCreatedAtDesc(projectId).stream()
                    .filter(s -> s.getLifecycleState() == SourceLifecycleState.READY)
                    .findFirst()
                    .orElse(null);
            if (readySource == null) {
                return null;
            }
            String scannersCsv = "Vulnerabilities,Misconfigurations,Secrets,SBOM";
            List<ScanLifecycleState> activeStates = List.of(ScanLifecycleState.QUEUED, ScanLifecycleState.RUNNING);
            if (scanRepository.existsByProjectIdAndSourceIdAndScannersCsvAndLifecycleStateIn(
                    project.getId(), readySource.getId(), scannersCsv, activeStates)) {
                return null;
            }
            Scan created = new Scan(
                    project.getOrganization(),
                    project,
                    readySource,
                    project.getCreatedBy(),
                    env,
                    env.getLabel(),
                    scannersCsv,
                    readySource.getSha256Digest()
            );
            return scanRepository.saveAndFlush(created).getId();
        });
        if (scanId != null) {
            auditService.record(organizationId, null, triggeredByEmail, scanId,
                    "SCHEDULED_SCAN_TRIGGERED", "/api/v1/schedules", projectId.toString(),
                    AuditResult.SUCCESS, null, Map.of("environment", env.name()));
            scanJobDispatcher.enqueue(scanId);
        }
        return scanId;
    }

    private static List<String> normalizeScanners(List<String> requested) {
        Set<String> out = new LinkedHashSet<>();
        for (String item : requested) {
            if (item == null || item.isBlank()) {
                continue;
            }
            String canonical = SUPPORTED_SCANNERS.get(item.trim().toLowerCase(Locale.ROOT));
            if (canonical == null) {
                throw new BadRequestException("UNSUPPORTED_SCANNER", "Unsupported scanner type requested: " + item);
            }
            out.add(canonical);
        }
        if (out.isEmpty()) {
            throw new BadRequestException("VALIDATION_ERROR", "At least one supported scanner must be selected.");
        }
        return List.copyOf(out);
    }
}
