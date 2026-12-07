package com.deployshield.artifact.service;

import com.deployshield.artifact.model.*;
import com.deployshield.artifact.oci.OciReferenceParser;
import com.deployshield.artifact.oci.OciRegistryClient;
import com.deployshield.artifact.repository.*;
import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.config.StorageProperties;
import com.deployshield.finding.FindingType;
import com.deployshield.finding.SecretRedactor;
import com.deployshield.finding.Severity;
import com.deployshield.intelligence.KevCatalogEntryRepository;
import com.deployshield.intelligence.VulnerabilityMetadataEntity;
import com.deployshield.intelligence.VulnerabilityMetadataRepository;
import com.deployshield.scanner.ScanCancelledException;
import com.deployshield.scanner.ScanTimedOutException;
import com.deployshield.scanner.ScannerExecutionException;
import com.deployshield.scanner.ScannerRunnerClient;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import java.util.HexFormat;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

@Component
public class ArtifactScanWorker {

    private static final Logger log = LoggerFactory.getLogger(ArtifactScanWorker.class);

    private final ContainerArtifactRepository artifactRepository;
    private final ArtifactRegistryRepository registryRepository;
    private final ArtifactScanJobRepository scanJobRepository;
    private final ArtifactFindingRepository findingRepository;
    private final ArtifactRiskAssessmentRepository riskAssessmentRepository;
    private final OciRegistryClient ociRegistryClient;
    private final ScannerRunnerClient scannerRunnerClient;
    private final ArtifactSbomService artifactSbomService;
    private final VulnerabilityMetadataRepository metadataRepository;
    private final KevCatalogEntryRepository kevRepository;
    private final StorageProperties storageProperties;
    private final ObjectMapper objectMapper;
    private final AuditService auditService;

    public ArtifactScanWorker(
            ContainerArtifactRepository artifactRepository,
            ArtifactRegistryRepository registryRepository,
            ArtifactScanJobRepository scanJobRepository,
            ArtifactFindingRepository findingRepository,
            ArtifactRiskAssessmentRepository riskAssessmentRepository,
            OciRegistryClient ociRegistryClient,
            ScannerRunnerClient scannerRunnerClient,
            ArtifactSbomService artifactSbomService,
            VulnerabilityMetadataRepository metadataRepository,
            KevCatalogEntryRepository kevRepository,
            StorageProperties storageProperties,
            ObjectMapper objectMapper,
            AuditService auditService
    ) {
        this.artifactRepository = artifactRepository;
        this.registryRepository = registryRepository;
        this.scanJobRepository = scanJobRepository;
        this.findingRepository = findingRepository;
        this.riskAssessmentRepository = riskAssessmentRepository;
        this.ociRegistryClient = ociRegistryClient;
        this.scannerRunnerClient = scannerRunnerClient;
        this.artifactSbomService = artifactSbomService;
        this.metadataRepository = metadataRepository;
        this.kevRepository = kevRepository;
        this.storageProperties = storageProperties;
        this.objectMapper = objectMapper;
        this.auditService = auditService;
    }

    public void executeScanJob(UUID scanJobId) {
        ArtifactScanJobEntity job = scanJobRepository.findById(scanJobId).orElse(null);
        if (job == null) {
            return;
        }
        ContainerArtifactEntity artifact = artifactRepository.findById(job.getArtifactId()).orElse(null);
        if (artifact == null) {
            failJob(job, "ARTIFACT_MISSING", "Container artifact record was deleted before execution.");
            return;
        }

        Path storageRoot = Path.of(storageProperties.root()).toAbsolutePath().normalize();
        String artifactRelPath = "artifacts/" + artifact.getOrganizationId() + "/" + artifact.getProjectId()
                + "/" + artifact.getId() + "/image.tar";
        String workRelPath = "artifact-work/" + job.getId();
        Path archivePath = storageRoot.resolve(artifactRelPath).normalize();
        Path workDir = storageRoot.resolve(workRelPath).normalize();

        try {
            job.setStatus(ArtifactScanStatus.ACQUIRING);
            job.setStartedAt(Instant.now());
            job.setStorageRelPath(artifactRelPath);
            scanJobRepository.saveAndFlush(job);

            checkCancelled(job);
            ArtifactRegistryEntity registry = resolveRegistry(artifact);
            OciReferenceParser.ParsedOciRef parsedRef = OciReferenceParser.parse(artifact.getRequestedRef());

            OciRegistryClient.AcquiredOciArtifact acquired =
                    ociRegistryClient.acquireAndVerifyOciArchive(registry, parsedRef, archivePath);

            job.setStatus(ArtifactScanStatus.VERIFYING);
            job.setArchiveSha256(acquired.archiveSha256());
            scanJobRepository.saveAndFlush(job);

            artifact.setManifestDigest(acquired.resolvedManifestDigest());
            artifact.setDigestAlgorithm("SHA-256");
            artifact.setManifestMediaType(acquired.manifestMediaType());
            artifact.setMultiPlatformIndex(acquired.multiPlatformIndex());
            artifact.setArchitecture(acquired.architecture());
            artifact.setOsName(acquired.osName());
            artifact.setConfigDigest(acquired.configDigest());
            artifact.setConfigMediaType(acquired.configMediaType());
            artifact.setLayerDigestsJson(objectMapper.writeValueAsString(acquired.layerDigests()));
            artifact.setCompressedSizeBytes(acquired.compressedSizeBytes());
            artifact.setDigestVerificationStatus(DigestVerificationStatus.VERIFIED);
            artifact.setVerificationError(null);
            artifact.setImmutableReference(parsedRef.immutableRefOrNull(acquired.resolvedManifestDigest()));
            artifactRepository.saveAndFlush(artifact);

            checkCancelled(job);
            Files.createDirectories(workDir);
            job.setStatus(ArtifactScanStatus.SCANNING);
            scanJobRepository.saveAndFlush(job);

            ScannerRunnerClient.RunnerScanResponse scanResp = scannerRunnerClient.executeImageScan(
                    job.getId(), artifactRelPath, workRelPath, () -> isCancelRequested(job.getId()));
            ScannerRunnerClient.RunnerSbomResponse sbomResp = scannerRunnerClient.executeImageSbom(
                    job.getId(), artifactRelPath, workRelPath, () -> isCancelRequested(job.getId()));

            job.setScannerVersion(scanResp.scannerVersion());
            if (scanResp.cache() != null) {
                job.setTrivyDbVersion(scanResp.cache().dbVersion());
            }
            job.setStatus(ArtifactScanStatus.ANALYZING);
            scanJobRepository.saveAndFlush(job);

            Path reportPath = storageRoot.resolve(scanResp.reportRelPath()).normalize();
            Path sbomPath = storageRoot.resolve(sbomResp.sbomRelPath()).normalize();

            List<ArtifactFindingEntity> findings = parseAndEnrichFindings(artifact, job, reportPath);
            findingRepository.saveAll(findings);
            if (Files.isRegularFile(sbomPath)) {
                artifactSbomService.persistFromImageSbom(artifact, job, sbomPath);
            }

            persistArtifactRisk(artifact, job, findings);

            int crit = 0, high = 0, med = 0, low = 0, sec = 0, mis = 0;
            for (ArtifactFindingEntity f : findings) {
                switch (f.getSeverity()) {
                    case CRITICAL -> crit++;
                    case HIGH -> high++;
                    case MEDIUM -> med++;
                    case LOW -> low++;
                    case INFO, UNKNOWN -> {}
                }
                if (f.getType() == FindingType.SECRET) sec++;
                if (f.getType() == FindingType.MISCONFIGURATION) mis++;
            }
            job.setFindingCount(findings.size());
            job.setCriticalCount(crit);
            job.setHighCount(high);
            job.setMediumCount(med);
            job.setLowCount(low);
            job.setSecretCount(sec);
            job.setMisconfigCount(mis);
            job.setStatus(ArtifactScanStatus.COMPLETED);
            job.setCompletedAt(Instant.now());
            scanJobRepository.saveAndFlush(job);

            auditService.record(artifact.getOrganizationId(), null, job.getTriggeredByEmail(),
                    artifact.getId(), "ARTIFACT_SCAN_COMPLETED",
                    artifact.getImmutableReference() != null ? artifact.getImmutableReference() : artifact.getRequestedRef(),
                    artifact.getRepositoryName(), AuditResult.SUCCESS, null,
                    Map.of("scanJobId", job.getId().toString(), "findings", findings.size()));
        } catch (OciRegistryClient.RegistryAccessException ex) {
            if (ex.getErrorCode().contains("DIGEST_MISMATCH")) {
                artifact.setDigestVerificationStatus(DigestVerificationStatus.MISMATCH);
            } else {
                artifact.setDigestVerificationStatus(DigestVerificationStatus.FAILED);
            }
            artifact.setVerificationError(truncate(ex.getMessage(), 380));
            artifactRepository.saveAndFlush(artifact);
            failJob(job, ex.getErrorCode(), ex.getMessage());
        } catch (ScanCancelledException ex) {
            job.setStatus(ArtifactScanStatus.CANCELLED);
            job.setErrorCode("SCAN_CANCELLED");
            job.setErrorMessage(truncate(ex.getMessage(), 380));
            job.setCompletedAt(Instant.now());
            scanJobRepository.saveAndFlush(job);
        } catch (ScanTimedOutException ex) {
            job.setStatus(ArtifactScanStatus.TIMED_OUT);
            job.setErrorCode("SCAN_TIMED_OUT");
            job.setErrorMessage(truncate(ex.getMessage(), 380));
            job.setCompletedAt(Instant.now());
            scanJobRepository.saveAndFlush(job);
        } catch (ScannerExecutionException ex) {
            failJob(job, ex.getErrorCode(), ex.getMessage());
        } catch (Exception ex) {
            log.warn("Artifact scan {} failed unexpectedly: {}", scanJobId, ex.getMessage());
            failJob(job, "ARTIFACT_SCAN_ERROR", ex.getMessage() != null ? ex.getMessage() : "Unexpected artifact scan failure.");
        } finally {
            deleteQuietly(workDir);
        }
    }

    private ArtifactRegistryEntity resolveRegistry(ContainerArtifactEntity artifact) {
        if (artifact.getRegistryId() != null) {
            return registryRepository.findByIdAndOrganizationId(artifact.getRegistryId(), artifact.getOrganizationId())
                    .orElseThrow(() -> new OciRegistryClient.RegistryAccessException(
                            "REGISTRY_NOT_FOUND", "Configured container registry no longer exists."));
        }
        Optional<ArtifactRegistryEntity> matched = registryRepository.findFirstByOrganizationIdAndRegistryHostAndStatus(
                artifact.getOrganizationId(), artifact.getRegistryHost(), RegistryStatus.ACTIVE);
        if (matched.isPresent()) {
            artifact.setRegistryId(matched.get().getId());
            return matched.get();
        }
        ArtifactRegistryEntity ephemeral = new ArtifactRegistryEntity();
        ephemeral.setRegistryHost(artifact.getRegistryHost());
        ephemeral.setRegistryType(RegistryType.OCI_V2);
        ephemeral.setBaseUrl("https://" + artifact.getRegistryHost());
        ephemeral.setTlsVerify(true);
        ephemeral.setAllowPrivateNetwork(false);
        ephemeral.setAuthMode(RegistryAuthMode.ANONYMOUS);
        return ephemeral;
    }

    private List<ArtifactFindingEntity> parseAndEnrichFindings(
            ContainerArtifactEntity artifact,
            ArtifactScanJobEntity job,
            Path reportPath
    ) throws IOException {
        if (!Files.isRegularFile(reportPath)) {
            return List.of();
        }
        JsonNode root = objectMapper.readTree(reportPath.toFile());
        Map<String, ArtifactFindingEntity> deduped = new LinkedHashMap<>();
        Set<String> cves = new LinkedHashSet<>();

        JsonNode results = root.path("Results");
        if (results.isArray()) {
            for (JsonNode res : results) {
                String target = res.path("Target").asText("");
                JsonNode vulns = res.path("Vulnerabilities");
                if (vulns.isArray()) {
                    for (JsonNode v : vulns) {
                        String cve = v.path("VulnerabilityID").asText("");
                        String pkg = v.path("PkgName").asText("");
                        String inst = v.path("InstalledVersion").asText("");
                        String fixed = v.path("FixedVersion").asText(null);
                        String layerDigest = v.path("Layer").path("Digest").asText(null);
                        String title = v.path("Title").asText(cve + " in " + pkg);
                        Severity sev = parseSeverity(v.path("Severity").asText("MEDIUM"));
                        String key = sha256("VULN|" + cve + "|" + pkg + "|" + inst);
                        if (!cve.isBlank()) cves.add(cve.toUpperCase(Locale.ROOT));

                        ArtifactFindingEntity e = new ArtifactFindingEntity();
                        e.setOrganizationId(artifact.getOrganizationId());
                        e.setProjectId(artifact.getProjectId());
                        e.setArtifactId(artifact.getId());
                        e.setArtifactScanId(job.getId());
                        e.setDedupKey(key);
                        e.setTitle(truncate(SecretRedactor.redactText(title), 250));
                        e.setDescription(SecretRedactor.redactText(v.path("Description").asText("")));
                        e.setType(FindingType.VULNERABILITY);
                        e.setSeverity(sev);
                        e.setLayerDigest(layerDigest);
                        e.setTarget(truncate(target, 250));
                        e.setPackageName(truncate(pkg, 175));
                        e.setInstalledVersion(truncate(inst, 78));
                        e.setFixedVersion(fixed != null && !fixed.isBlank() ? truncate(fixed, 78) : null);
                        e.setCve(truncate(cve.toUpperCase(Locale.ROOT), 60));
                        e.setPurl(truncate(v.path("PkgIdentifier").path("PURL").asText(null), 315));
                        e.setFixAvailable(fixed != null && !fixed.isBlank());
                        e.setRawSource("trivy-image");
                        deduped.putIfAbsent(key, e);
                    }
                }
                JsonNode secrets = res.path("Secrets");
                if (secrets.isArray()) {
                    for (JsonNode s : secrets) {
                        String ruleId = s.path("RuleID").asText("SECRET");
                        String title = s.path("Title").asText("Hardcoded secret in container layer");
                        int line = s.path("StartLine").asInt(0);
                        Severity sev = parseSeverity(s.path("Severity").asText("CRITICAL"));
                        String key = sha256("SEC|" + ruleId + "|" + target + "|" + line);

                        ArtifactFindingEntity e = new ArtifactFindingEntity();
                        e.setOrganizationId(artifact.getOrganizationId());
                        e.setProjectId(artifact.getProjectId());
                        e.setArtifactId(artifact.getId());
                        e.setArtifactScanId(job.getId());
                        e.setDedupKey(key);
                        e.setTitle(truncate(SecretRedactor.redactText(title), 250));
                        e.setType(FindingType.SECRET);
                        e.setSeverity(sev);
                        e.setLayerDigest(s.path("Layer").path("Digest").asText(null));
                        e.setTarget(truncate(target, 250));
                        e.setEvidenceRedacted(SecretRedactor.redactText(s.path("Match").asText("Detected secret pattern [REDACTED]")));
                        e.setRawSource("trivy-image-secret");
                        deduped.putIfAbsent(key, e);
                    }
                }
            }
        }

        if (!cves.isEmpty()) {
            Set<String> kevSet = new HashSet<>();
            kevRepository.findAllByCveIdIn(cves).forEach(k -> kevSet.add(k.getCveId().toUpperCase(Locale.ROOT)));
            Map<String, VulnerabilityMetadataEntity> metaMap = new HashMap<>();
            for (VulnerabilityMetadataEntity m : metadataRepository.findAllByCveIdIn(cves)) {
                metaMap.putIfAbsent(m.getCveId().toUpperCase(Locale.ROOT), m);
            }
            for (ArtifactFindingEntity f : deduped.values()) {
                if (f.getCve() != null) {
                    VulnerabilityMetadataEntity m = metaMap.get(f.getCve());
                    boolean kev = kevSet.contains(f.getCve()) || (m != null && m.isKevListed());
                    f.setKevListed(kev);
                    if (m != null) {
                        if (m.getCvssBaseScore() != null) f.setCvssScore(m.getCvssBaseScore().doubleValue());
                        if (m.getEpssScore() != null) f.setEpssScore(m.getEpssScore().doubleValue());
                    }
                }
            }
        }

        for (ArtifactFindingEntity f : deduped.values()) {
            double base = f.getCvssScore() != null ? f.getCvssScore() * 10.0 : severityBase(f.getSeverity());
            double intelBoost = f.isKevListed() ? 18.0 : (f.getEpssScore() != null ? f.getEpssScore() * 15.0 : 0.0);
            double fixAdj = f.getType() == FindingType.VULNERABILITY && !f.isFixAvailable() ? 5.0 : 0.0;
            double score = Math.min(100.0, Math.round((base * 0.78 + intelBoost + fixAdj) * 10.0) / 10.0);
            double uncertainty = f.getCvssScore() == null && f.getType() == FindingType.VULNERABILITY ? 8.0 : 2.5;
            f.setContextualScore(score);
            f.setUncertaintyUpper(Math.min(100.0, score + uncertainty));
        }
        return new ArrayList<>(deduped.values());
    }

    private void persistArtifactRisk(
            ContainerArtifactEntity artifact,
            ArtifactScanJobEntity job,
            List<ArtifactFindingEntity> findings
    ) throws IOException {
        double maxScore = findings.stream().mapToDouble(f -> f.getContextualScore() != null ? f.getContextualScore() : 0.0).max().orElse(0.0);
        double maxUpper = findings.stream().mapToDouble(f -> f.getUncertaintyUpper() != null ? f.getUncertaintyUpper() : 0.0).max().orElse(0.0);
        double avgTop = findings.stream()
                .map(f -> f.getContextualScore() != null ? f.getContextualScore() : 0.0)
                .sorted(Comparator.reverseOrder())
                .limit(5)
                .mapToDouble(Double::doubleValue)
                .average()
                .orElse(0.0);
        double riskIndex = Math.round((maxScore * 0.65 + avgTop * 0.35) * 10.0) / 10.0;
        double coverage = artifact.getDigestVerificationStatus() == DigestVerificationStatus.VERIFIED ? 85.0 : 40.0;

        ArtifactRiskAssessmentEntity ra = new ArtifactRiskAssessmentEntity();
        ra.setOrganizationId(artifact.getOrganizationId());
        ra.setProjectId(artifact.getProjectId());
        ra.setArtifactId(artifact.getId());
        ra.setArtifactScanId(job.getId());
        ra.setEnvironment("PRODUCTION");
        ra.setEngineVersion("dcrs-art-v1.0");
        ra.setRiskIndex(riskIndex);
        ra.setMaxFindingScore(maxScore);
        ra.setMaxUncertaintyUpper(maxUpper);
        ra.setEvidenceCoveragePct(coverage);
        ra.setGraphRiskSummaryJson(objectMapper.writeValueAsString(Map.of(
                "artifactDigestVerified", artifact.getDigestVerificationStatus() == DigestVerificationStatus.VERIFIED,
                "findingCount", findings.size()
        )));
        ra.setScoreBreakdownJson(objectMapper.writeValueAsString(Map.of(
                "maxFindingScore", maxScore,
                "avgTopFiveScore", avgTop,
                "maxUncertaintyUpper", maxUpper
        )));
        ra.setExplanation("Computed artifact contextual risk index " + riskIndex
                + " across " + findings.size() + " container findings.");
        riskAssessmentRepository.saveAndFlush(ra);
    }

    private void checkCancelled(ArtifactScanJobEntity job) {
        if (isCancelRequested(job.getId())) {
            throw new ScanCancelledException("Artifact scan cancellation requested.");
        }
    }

    private boolean isCancelRequested(UUID jobId) {
        return scanJobRepository.findById(jobId).map(ArtifactScanJobEntity::isCancelRequested).orElse(false);
    }

    private void failJob(ArtifactScanJobEntity job, String code, String message) {
        job.setStatus(ArtifactScanStatus.FAILED);
        job.setErrorCode(truncate(code, 60));
        job.setErrorMessage(truncate(SecretRedactor.redactText(message), 380));
        job.setCompletedAt(Instant.now());
        scanJobRepository.saveAndFlush(job);
    }

    private static Severity parseSeverity(String raw) {
        if (raw == null) return Severity.MEDIUM;
        return switch (raw.trim().toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> Severity.CRITICAL;
            case "HIGH" -> Severity.HIGH;
            case "LOW" -> Severity.LOW;
            case "INFO" -> Severity.INFO;
            default -> Severity.MEDIUM;
        };
    }

    private static double severityBase(Severity s) {
        return switch (s) {
            case CRITICAL -> 92.0;
            case HIGH -> 76.0;
            case MEDIUM -> 50.0;
            case LOW -> 24.0;
            case INFO -> 10.0;
            case UNKNOWN -> 40.0;
        };
    }

    private static String sha256(String input) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(input.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max);
    }

    private static void deleteQuietly(Path dir) {
        if (dir == null || !Files.exists(dir)) return;
        try (var walk = Files.walk(dir)) {
            walk.sorted((a, b) -> b.compareTo(a)).forEach(p -> {
                try { Files.deleteIfExists(p); } catch (IOException ignored) {}
            });
        } catch (IOException ignored) {}
    }
}
