package com.deployshield.scanner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ConflictException;
import com.deployshield.common.Environment;
import com.deployshield.common.ServiceBusyException;
import com.deployshield.config.ScannerProperties;
import com.deployshield.config.StorageProperties;
import com.deployshield.finding.FindingNormalizerAndDeduplicator;
import com.deployshield.finding.FindingRepository;
import com.deployshield.organization.Organization;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.project.ProjectSource;
import com.deployshield.project.ProjectSourceRepository;
import com.deployshield.project.RepoType;
import com.deployshield.project.SourceFile;
import com.deployshield.project.SourceFileCategory;
import com.deployshield.project.SourceFileRepository;
import com.deployshield.project.SourceLifecycleState;
import com.deployshield.project.SourceStorageService;
import com.deployshield.project.SourceType;
import com.deployshield.sbom.SbomArtifactRepository;
import com.deployshield.sbom.SbomComponentRepository;
import com.deployshield.sbom.SbomService;
import com.deployshield.scanner.rules.StaticRuleScanner;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.SimpleTransactionStatus;

@ExtendWith(MockitoExtension.class)
class ScanServiceAndWorkerTest {

    @TempDir
    Path tempStorage;

    @Mock private ScanRepository scanRepository;
    @Mock private ProjectRepository projectRepository;
    @Mock private ProjectSourceRepository projectSourceRepository;
    @Mock private SourceFileRepository sourceFileRepository;
    @Mock private UserRepository userRepository;
    @Mock private ScannerHealthService scannerHealthService;
    @Mock private ScanJobDispatcher scanJobDispatcher;
    @Mock private ScanEventService scanEventService;
    @Mock private AuditService auditService;
    @Mock private ScannerAdapter scannerAdapter;
    @Mock private FindingRepository findingRepository;
    @Mock private SbomArtifactRepository sbomArtifactRepository;
    @Mock private SbomComponentRepository sbomComponentRepository;
    @Mock private SbomService sbomService;
    @Mock private com.deployshield.intelligence.VulnerabilityIntelligenceService intelligenceService;
    @Mock private com.deployshield.intelligence.VulnerabilityEnrichmentService enrichmentService;
    @Mock private com.deployshield.risk.RiskAssessmentService riskAssessmentService;
    @Mock private PlatformTransactionManager transactionManager;

    private SourceStorageService storageService;
    private ScanService scanService;
    private ScanWorker scanWorker;
    private ScanCancellationService cancellationService;
    private Organization org;
    private User devUser;
    private DeployShieldPrincipal principal;
    private Project project;
    private ProjectSource readySource;

    @BeforeEach
    void setUp() throws Exception {
        lenient().when(transactionManager.getTransaction(any())).thenReturn(new SimpleTransactionStatus());
        storageService = new SourceStorageService(new StorageProperties(tempStorage.toString(), 500_000_000L, 4, 30));
        Files.createDirectories(tempStorage.resolve("temporary"));
        Files.createDirectories(tempStorage.resolve("sources"));
        Files.createDirectories(tempStorage.resolve("scan-work"));
        Files.createDirectories(tempStorage.resolve("sboms"));
        Files.createDirectories(tempStorage.resolve("scanner-cache/trivy"));

        ScannerProperties props = ScannerProperties.forTest(null, 2, 2, 60L, 1024 * 1024L, 48L, 100);
        cancellationService = new ScanCancellationService();

        scanService = new ScanService(
                scanRepository, projectRepository, projectSourceRepository, userRepository,
                props, scannerHealthService, scanJobDispatcher, cancellationService,
                scanEventService, auditService, transactionManager
        );

        ObjectMapper mapper = new ObjectMapper();
        scanWorker = new ScanWorker(
                scanRepository, projectRepository, projectSourceRepository, sourceFileRepository,
                storageService, scannerAdapter, new StaticRuleScanner(storageService),
                new FindingNormalizerAndDeduplicator(mapper), findingRepository,
                sbomService,
                sbomArtifactRepository, sbomComponentRepository,
                intelligenceService, enrichmentService,
                scanEventService, cancellationService, auditService, riskAssessmentService, transactionManager
        );

        org = new Organization("Org A", "org-a");
        setId(org, UUID.randomUUID());
        devUser = new User(org, "Dev", "dev@example.com", "hash", Role.DEVELOPER);
        setId(devUser, UUID.randomUUID());
        principal = new DeployShieldPrincipal(devUser);

        project = new Project(org, devUser, "api", null, Environment.PRODUCTION, RepoType.ZIP, "Java");
        setId(project, UUID.randomUUID());
        readySource = new ProjectSource(project, devUser, SourceType.ZIP, "api.zip", 1024L);
        setId(readySource, UUID.randomUUID());
        readySource.setFileCount(1);
        readySource.setExtractedSizeBytes(1024L);
        readySource.setStorageKey("key");
        readySource.setSha256Digest("a".repeat(64));
        readySource.setLifecycleState(SourceLifecycleState.READY);
    }

    @Test
    void enforcesReadySourceDuplicateQueueLimitAndScannerAvailability() throws Exception {
        when(scannerHealthService.isTrivyReadyForScan()).thenReturn(false);
        assertThatThrownBy(() -> scanService.startScan(
                principal,
                new StartScanRequest(project.getId(), readySource.getId(), List.of("Vulnerabilities"), Environment.PRODUCTION, "Production"),
                "127.0.0.1"
        )).isInstanceOf(ScannerUnavailableException.class)
                .extracting("code").isEqualTo("SCANNER_UNAVAILABLE");

        when(scannerHealthService.isTrivyReadyForScan()).thenReturn(true);
        when(projectRepository.findByIdAndOrganizationId(project.getId(), org.getId())).thenReturn(Optional.of(project));

        ProjectSource pendingSource = new ProjectSource(project, devUser, SourceType.ZIP, "bad.zip", 10L);
        setId(pendingSource, UUID.randomUUID());
        when(projectSourceRepository.findOwnedSource(pendingSource.getId(), project.getId(), org.getId()))
                .thenReturn(Optional.of(pendingSource));

        assertThatThrownBy(() -> scanService.startScan(
                principal,
                new StartScanRequest(project.getId(), pendingSource.getId(), List.of("Vulnerabilities"), Environment.PRODUCTION, "Production"),
                "127.0.0.1"
        )).isInstanceOf(BadRequestException.class)
                .extracting("code").isEqualTo("SOURCE_NOT_READY");

        when(projectSourceRepository.findOwnedSource(readySource.getId(), project.getId(), org.getId()))
                .thenReturn(Optional.of(readySource));
        when(scanRepository.existsByProjectIdAndSourceIdAndScannersCsvAndLifecycleStateIn(any(), any(), any(), any()))
                .thenReturn(true);
        assertThatThrownBy(() -> scanService.startScan(
                principal,
                new StartScanRequest(project.getId(), readySource.getId(), List.of("Vulnerabilities"), Environment.PRODUCTION, "Production"),
                "127.0.0.1"
        )).isInstanceOf(ConflictException.class)
                .extracting("code").isEqualTo("DUPLICATE_SCAN_ACTIVE");

        when(scanRepository.existsByProjectIdAndSourceIdAndScannersCsvAndLifecycleStateIn(any(), any(), any(), any()))
                .thenReturn(false);
        when(scanRepository.countByLifecycleStateIn(any())).thenReturn(2L);
        assertThatThrownBy(() -> scanService.startScan(
                principal,
                new StartScanRequest(project.getId(), readySource.getId(), List.of("Vulnerabilities"), Environment.PRODUCTION, "Production"),
                "127.0.0.1"
        )).isInstanceOf(ServiceBusyException.class)
                .extracting("code").isEqualTo("SCAN_QUEUE_FULL");
    }

    @Test
    void marksScanFailedTimedOutAndCancelledAndCleansWorkDir() throws Exception {
        Path srcDir = storageService.allocateSourceDir(org.getId(), project.getId(), readySource.getId());
        Files.writeString(srcDir.resolve("README.txt"), "hello");
        SourceFile sf = new SourceFile(readySource, project, "README.txt", "README.txt", "txt", SourceFileCategory.OTHER, 5L, "b".repeat(64));

        // 1. Scanner process failure -> FAILED (never COMPLETED)
        Scan failScan = prepareQueuedScan("Vulnerabilities");
        when(scannerAdapter.scanFilesystem(eq(failScan.getId()), any(), any(), any(), any()))
                .thenThrow(new ScannerExecutionException("SCANNER_EXECUTION_FAILED", "boom"));
        when(sourceFileRepository.findAllBySourceIdAndProjectIdOrderByRelativePathAsc(readySource.getId(), project.getId()))
                .thenReturn(List.of(sf));

        scanWorker.executeScanJob(failScan.getId());
        assertThat(failScan.getLifecycleState()).isEqualTo(ScanLifecycleState.FAILED);
        assertThat(failScan.getStatus()).isEqualTo(ScanStatus.FAILED);
        assertThat(failScan.getErrorCode()).isEqualTo("SCANNER_EXECUTION_FAILED");
        assertThat(Files.exists(tempStorage.resolve("scan-work").resolve(failScan.getId().toString()))).isFalse();

        // 2. Timeout -> TIMED_OUT (contract FAILED)
        Scan timeoutScan = prepareQueuedScan("Vulnerabilities");
        when(scannerAdapter.scanFilesystem(eq(timeoutScan.getId()), any(), any(), any(), any()))
                .thenThrow(new ScanTimedOutException("timeout"));
        scanWorker.executeScanJob(timeoutScan.getId());
        assertThat(timeoutScan.getLifecycleState()).isEqualTo(ScanLifecycleState.TIMED_OUT);
        assertThat(timeoutScan.getStatus()).isEqualTo(ScanStatus.FAILED);
        assertThat(Files.exists(tempStorage.resolve("scan-work").resolve(timeoutScan.getId().toString()))).isFalse();

        // 3. Cancellation -> CANCELLED
        Scan cancelScan = prepareQueuedScan("Vulnerabilities");
        when(scannerAdapter.scanFilesystem(eq(cancelScan.getId()), any(), any(), any(), any()))
                .thenThrow(new ScanCancelledException("cancelled"));
        scanWorker.executeScanJob(cancelScan.getId());
        assertThat(cancelScan.getLifecycleState()).isEqualTo(ScanLifecycleState.CANCELLED);
        assertThat(cancelScan.getStatus()).isEqualTo(ScanStatus.CANCELLED);
        verify(scanEventService).emit(eq(cancelScan.getId()), eq(org.getId()), eq(ScanEventType.SCAN_CANCELLED), any(), any(), any(), any());
    }

    private Scan prepareQueuedScan(String scannersCsv) throws Exception {
        Scan s = new Scan(org, project, readySource, devUser, Environment.PRODUCTION, "Production", scannersCsv, "a".repeat(64));
        setId(s, UUID.randomUUID());
        when(scanRepository.findByIdForUpdate(s.getId())).thenReturn(Optional.of(s));
        when(scanRepository.findById(s.getId())).thenReturn(Optional.of(s));
        when(projectSourceRepository.findOwnedSource(readySource.getId(), project.getId(), org.getId()))
                .thenReturn(Optional.of(readySource));
        return s;
    }

    private static void setId(Object entity, UUID id) throws Exception {
        Field idField = entity.getClass().getSuperclass().getDeclaredField("id");
        idField.setAccessible(true);
        idField.set(entity, id);
    }
}
