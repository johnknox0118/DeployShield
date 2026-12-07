package com.deployshield.report.service;

import com.deployshield.artifact.model.*;
import com.deployshield.artifact.repository.*;
import com.deployshield.artifact.service.ArtifactSbomService;
import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.config.StorageProperties;
import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingRepository;
import com.deployshield.kubernetes.model.KubernetesAdmissionEventEntity;
import com.deployshield.kubernetes.repository.KubernetesAdmissionEventRepository;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.report.model.ReportJobEntity;
import com.deployshield.report.model.ReportJobFormat;
import com.deployshield.report.model.ReportJobType;
import com.deployshield.report.repository.ReportJobRepository;
import com.deployshield.sbom.SbomArtifactRepository;
import com.deployshield.scanner.ScanRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class ReportGenerationService {

    public record CreateReportRequest(
            ReportJobType reportType,
            ReportJobFormat format,
            UUID projectId,
            UUID artifactId,
            String title,
            String name
    ) {}

    public record ComplianceControlStatus(
            String framework,
            String controlId,
            String controlTitle,
            String evidenceStatus,
            String evidenceSummary
    ) {}

    public record DownloadedReport(
            String filename,
            String contentType,
            byte[] bytes
    ) {}

    private final ReportJobRepository reportJobRepository;
    private final ProjectRepository projectRepository;
    private final ScanRepository scanRepository;
    private final FindingRepository findingRepository;
    private final SbomArtifactRepository sbomArtifactRepository;
    private final ContainerArtifactRepository artifactRepository;
    private final ArtifactScanJobRepository artifactScanJobRepository;
    private final ArtifactFindingRepository artifactFindingRepository;
    private final ArtifactSignatureVerificationRepository signatureRepository;
    private final ArtifactProvenanceVerificationRepository provenanceRepository;
    private final ArtifactDeploymentAuthorizationRepository authorizationRepository;
    private final KubernetesAdmissionEventRepository admissionEventRepository;
    private final ArtifactSbomService artifactSbomService;
    private final StorageProperties storageProperties;
    private final ObjectMapper objectMapper;
    private final AuditService auditService;

    public ReportGenerationService(
            ReportJobRepository reportJobRepository,
            ProjectRepository projectRepository,
            ScanRepository scanRepository,
            FindingRepository findingRepository,
            SbomArtifactRepository sbomArtifactRepository,
            ContainerArtifactRepository artifactRepository,
            ArtifactScanJobRepository artifactScanJobRepository,
            ArtifactFindingRepository artifactFindingRepository,
            ArtifactSignatureVerificationRepository signatureRepository,
            ArtifactProvenanceVerificationRepository provenanceRepository,
            ArtifactDeploymentAuthorizationRepository authorizationRepository,
            KubernetesAdmissionEventRepository admissionEventRepository,
            ArtifactSbomService artifactSbomService,
            StorageProperties storageProperties,
            ObjectMapper objectMapper,
            AuditService auditService
    ) {
        this.reportJobRepository = reportJobRepository;
        this.projectRepository = projectRepository;
        this.scanRepository = scanRepository;
        this.findingRepository = findingRepository;
        this.sbomArtifactRepository = sbomArtifactRepository;
        this.artifactRepository = artifactRepository;
        this.artifactScanJobRepository = artifactScanJobRepository;
        this.artifactFindingRepository = artifactFindingRepository;
        this.signatureRepository = signatureRepository;
        this.provenanceRepository = provenanceRepository;
        this.authorizationRepository = authorizationRepository;
        this.admissionEventRepository = admissionEventRepository;
        this.artifactSbomService = artifactSbomService;
        this.storageProperties = storageProperties;
        this.objectMapper = objectMapper;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public List<ReportJobEntity> listReports(UUID organizationId) {
        return reportJobRepository.findAllByOrganizationIdOrderByGeneratedAtDesc(organizationId);
    }

    @Transactional
    public ReportJobEntity generateReport(
            DeployShieldPrincipal principal,
            CreateReportRequest req,
            String sourceIp
    ) throws IOException {
        UUID orgId = principal.getOrganizationId();
        ReportJobType type = req.reportType() != null ? req.reportType() : ReportJobType.COMPLIANCE_MAPPING;
        ReportJobFormat format = req.format() != null ? req.format() : ReportJobFormat.PDF;

        Project project = null;
        if (req.projectId() != null) {
            project = projectRepository.findByIdAndOrganizationId(req.projectId(), orgId)
                    .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
        }
        ContainerArtifactEntity artifact = null;
        if (req.artifactId() != null) {
            artifact = artifactRepository.findByIdAndOrganizationId(req.artifactId(), orgId)
                    .orElseThrow(() -> new ResourceNotFoundException("Container artifact not found."));
        }

        List<ComplianceControlStatus> controls = buildComplianceControls(orgId, project, artifact);
        Map<String, Object> reportPayload = buildStructuredReport(orgId, type, project, artifact, controls);

        String rawTitle = (req.title() != null && !req.title().isBlank()) ? req.title() : req.name();
        String baseTitle = (rawTitle != null && !rawTitle.isBlank())
                ? rawTitle.trim()
                : "DeployShield " + type.name().replace('_', ' ') + " Report";
        UUID jobId = UUID.randomUUID();

        byte[] content;
        String ext;
        String contentType;
        switch (format) {
            case PDF -> {
                content = renderPdfReport(baseTitle, principal.getEmail(), reportPayload, controls);
                ext = "pdf";
                contentType = "application/pdf";
            }
            case CSV -> {
                content = renderCsvReport(orgId, project, artifact, controls);
                ext = "csv";
                contentType = "text/csv; charset=utf-8";
            }
            case CYCLONEDX -> {
                if (artifact != null) {
                    content = artifactSbomService.loadRawSbomBytes(orgId, artifact.getId());
                } else {
                    content = objectMapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(reportPayload);
                }
                ext = "cdx.json";
                contentType = "application/json";
            }
            case JSON -> {
                content = objectMapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(reportPayload);
                ext = "json";
                contentType = "application/json";
            }
            default -> throw new BadRequestException("UNSUPPORTED_FORMAT", "Unsupported report format.");
        }

        String relKey = "reports/" + orgId + "/" + jobId + "." + ext;
        Path root = Path.of(storageProperties.root()).toAbsolutePath().normalize();
        Path dest = root.resolve(relKey).normalize();
        if (!dest.startsWith(root)) {
            throw new IllegalStateException("Report destination escaped storage root.");
        }
        Files.createDirectories(dest.getParent());
        Files.write(dest, content);

        ReportJobEntity job = new ReportJobEntity();
        job.setId(jobId);
        job.setOrganizationId(orgId);
        job.setProjectId(project != null ? project.getId() : null);
        job.setArtifactId(artifact != null ? artifact.getId() : null);
        job.setReportType(type);
        job.setFormat(format);
        job.setStatus("COMPLETED");
        job.setTitle(baseTitle.length() > 190 ? baseTitle.substring(0, 190) : baseTitle);
        job.setFilename("deployshield-report-" + jobId.toString().substring(0, 8) + "." + ext);
        job.setContentType(contentType);
        job.setByteSize(content.length);
        job.setSha256Digest(sha256Hex(content));
        job.setStorageKey(relKey);
        job.setComplianceSummaryJson(objectMapper.writeValueAsString(controls));
        job.setGeneratedByEmail(principal.getEmail());
        job = reportJobRepository.saveAndFlush(job);

        auditService.record(orgId, principal.getUserId(), principal.getEmail(), job.getId(),
                "SECURITY_REPORT_GENERATED", job.getFilename(), project != null ? project.getName() : "-",
                AuditResult.SUCCESS, sourceIp, Map.of("format", format.name(), "type", type.name()));
        return job;
    }

    @Transactional(readOnly = true)
    public DownloadedReport downloadReport(UUID organizationId, UUID reportId) throws IOException {
        ReportJobEntity job = reportJobRepository.findByIdAndOrganizationId(reportId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Report not found."));
        Path root = Path.of(storageProperties.root()).toAbsolutePath().normalize();
        Path file = root.resolve(job.getStorageKey()).normalize();
        if (!file.startsWith(root) || !Files.isRegularFile(file)) {
            throw new ResourceNotFoundException("Stored report file is unavailable.");
        }
        return new DownloadedReport(job.getFilename(), job.getContentType(), Files.readAllBytes(file));
    }

    @Transactional(readOnly = true)
    public List<ComplianceControlStatus> buildComplianceControls(
            UUID orgId,
            Project project,
            ContainerArtifactEntity artifact
    ) {
        List<Project> projects = project != null ? List.of(project) : projectRepository.findAllByOrganizationIdOrderByUpdatedAtDesc(orgId);
        List<ContainerArtifactEntity> artifacts = artifact != null ? List.of(artifact) : artifactRepository.findAllByOrganizationIdOrderByCreatedAtDesc(orgId);
        List<KubernetesAdmissionEventEntity> admissions = admissionEventRepository.findTop100ByOrganizationIdOrderByEvaluatedAtDesc(orgId);

        boolean hasSourceScans = projects.stream().anyMatch(p -> !scanRepository.findAllByProjectIdAndOrganizationIdOrderByStartedAtDesc(p.getId(), orgId).isEmpty());
        boolean hasSourceSbom = projects.stream().anyMatch(p -> sbomArtifactRepository.findFirstByProjectIdAndOrganizationIdOrderByGeneratedAtDesc(p.getId(), orgId).isPresent());
        boolean hasVerifiedDigest = artifacts.stream().anyMatch(a -> a.getDigestVerificationStatus() == DigestVerificationStatus.VERIFIED);
        boolean hasSignedArt = artifacts.stream().anyMatch(a ->
                signatureRepository.findFirstByArtifactIdOrderByVerifiedAtDesc(a.getId())
                        .map(s -> s.getVerificationStatus() == SignatureVerificationStatus.VERIFIED).orElse(false));
        boolean hasProv = artifacts.stream().anyMatch(a ->
                provenanceRepository.findFirstByArtifactIdOrderByVerifiedAtDesc(a.getId())
                        .map(p -> p.getVerificationStatus() == ProvenanceVerificationStatus.VERIFIED).orElse(false));
        boolean hasK8sAdmissions = !admissions.isEmpty();

        return List.of(
                new ComplianceControlStatus("NIST SP 800-218 (SSDF)", "PW.4 / PS.3",
                        "Software Component & CycloneDX SBOM Generation",
                        (hasSourceSbom || hasVerifiedDigest) ? "EVIDENCE_AVAILABLE" : (hasSourceScans ? "PARTIAL_EVIDENCE" : "NOT_ASSESSED"),
                        hasSourceSbom ? "CycloneDX SBOM artifacts generated from real project and image scans."
                                : "No CycloneDX SBOM recorded yet for target scope."),
                new ComplianceControlStatus("NIST SP 800-218 (SSDF)", "PS.1 / PS.2",
                        "Cryptographic Artifact Integrity & Provenance Attestation",
                        (hasSignedArt && hasProv) ? "EVIDENCE_AVAILABLE" : (hasSignedArt ? "PARTIAL_EVIDENCE" : "NOT_ASSESSED"),
                        "Verified Cosign signatures and signed in-toto/SLSA provenance attestations bound to immutable SHA-256 digests."),
                new ComplianceControlStatus("NIST SP 800-190", "4.1 / 4.2",
                        "Container Image Vulnerability Scanning & Trusted Registries",
                        hasVerifiedDigest ? "EVIDENCE_AVAILABLE" : "NOT_ASSESSED",
                        "Offline Trivy container image scanning with verified SHA-256 manifest, config, and layer digests."),
                new ComplianceControlStatus("CIS Kubernetes Benchmark / PSS", "5.2 / 5.7",
                        "Workload Privilege Escalation, hostPath & Digest Pin Enforcement",
                        hasK8sAdmissions ? "EVIDENCE_AVAILABLE" : "PARTIAL_EVIDENCE",
                        hasK8sAdmissions ? "Live AdmissionReview v1 events audited (" + admissions.size() + " recent reviews)."
                                : "Static policy rules configured; awaiting live Kubernetes cluster admission traffic."),
                new ComplianceControlStatus("OWASP Top 10 CI/CD", "CICD-SEC-9",
                        "Artifact Integrity Validation Prior to Deployment",
                        hasVerifiedDigest ? "EVIDENCE_AVAILABLE" : "NOT_ASSESSED",
                        "Separates SOURCE_STAGE_ONLY checks from ARTIFACT_DEPLOYMENT authorizations with live pre-deploy revalidation.")
        );
    }

    private Map<String, Object> buildStructuredReport(
            UUID orgId,
            ReportJobType type,
            Project project,
            ContainerArtifactEntity artifact,
            List<ComplianceControlStatus> controls
    ) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("reportType", type.name());
        out.put("generatedAt", Instant.now().toString());
        out.put("organizationId", orgId.toString());
        out.put("evidenceDisclaimer", "Automated security evidence summary only; does not replace formal third-party compliance audits.");

        if (project != null) {
            out.put("project", Map.of(
                    "id", project.getId().toString(),
                    "name", project.getName(),
                    "environment", project.getEnvironment().name(),
                    "riskScore", project.getRiskScore(),
                    "criticalCount", project.getCriticalCount(),
                    "highCount", project.getHighCount()
            ));
        }
        List<Finding> sourceFindings = findingRepository.findAllByOrganizationIdOrderByLastSeenAtDesc(orgId)
                .stream()
                .filter(f -> project == null || f.getProject().getId().equals(project.getId()))
                .limit(200)
                .toList();
        out.put("sourceFindingsCount", sourceFindings.size());

        List<ContainerArtifactEntity> artifacts = artifact != null ? List.of(artifact)
                : artifactRepository.findAllByOrganizationIdOrderByCreatedAtDesc(orgId);
        List<Map<String, Object>> artSummaries = new ArrayList<>();
        for (ContainerArtifactEntity a : artifacts) {
            var latestScan = artifactScanJobRepository.findFirstByArtifactIdAndStatusOrderByCompletedAtDesc(a.getId(), ArtifactScanStatus.COMPLETED).orElse(null);
            var latestSig = signatureRepository.findFirstByArtifactIdOrderByVerifiedAtDesc(a.getId()).orElse(null);
            var latestProv = provenanceRepository.findFirstByArtifactIdOrderByVerifiedAtDesc(a.getId()).orElse(null);
            var latestAuth = authorizationRepository.findFirstByArtifactIdOrderByDecidedAtDesc(a.getId()).orElse(null);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("artifactId", a.getId().toString());
            row.put("reference", a.getImmutableReference() != null ? a.getImmutableReference() : a.getRequestedRef());
            row.put("digestStatus", a.getDigestVerificationStatus().name());
            row.put("findingCount", latestScan != null ? latestScan.getFindingCount() : 0);
            row.put("criticalCount", latestScan != null ? latestScan.getCriticalCount() : 0);
            row.put("signatureStatus", latestSig != null ? latestSig.getVerificationStatus().name() : "UNVERIFIED");
            row.put("provenanceStatus", latestProv != null ? latestProv.getVerificationStatus().name() : "UNVERIFIED");
            row.put("deploymentDecision", latestAuth != null ? latestAuth.getDecision().name() + "/" + latestAuth.getValidityStatus().name() : "NOT_EVALUATED");
            artSummaries.add(row);
        }
        out.put("artifacts", artSummaries);

        List<KubernetesAdmissionEventEntity> admissions = admissionEventRepository.findTop100ByOrganizationIdOrderByEvaluatedAtDesc(orgId);
        long allowedCount = admissions.stream().filter(KubernetesAdmissionEventEntity::isAllowed).count();
        long deniedCount = admissions.size() - allowedCount;
        out.put("kubernetesAdmissionSummary", Map.of(
                "totalInspected", admissions.size(),
                "allowedCount", allowedCount,
                "deniedCount", deniedCount
        ));
        out.put("complianceControls", controls);
        return out;
    }

    private byte[] renderPdfReport(
            String title,
            String generatedBy,
            Map<String, Object> data,
            List<ComplianceControlStatus> controls
    ) throws IOException {
        try (PDDocument doc = new PDDocument(); ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            PDPage page = new PDPage(PDRectangle.LETTER);
            doc.addPage(page);

            PDType1Font bold = new PDType1Font(Standard14Fonts.FontName.HELVETICA_BOLD);
            PDType1Font regular = new PDType1Font(Standard14Fonts.FontName.HELVETICA);

            try (PDPageContentStream cs = new PDPageContentStream(doc, page)) {
                float y = 745f;
                cs.beginText();
                cs.setFont(bold, 16);
                cs.newLineAtOffset(50, y);
                cs.showText(pdfSafe(title));
                cs.endText();

                y -= 20;
                y = writeLine(cs, regular, 9, 50, y,
                        "Generated: " + Instant.now() + "  |  Author: " + generatedBy);
                y = writeLine(cs, regular, 9, 50, y,
                        "Disclaimer: " + data.get("evidenceDisclaimer"));

                y -= 12;
                y = writeLine(cs, bold, 12, 50, y, "Executive Security & Admission Evidence");
                y = writeLine(cs, regular, 10, 55, y,
                        "Source Findings Recorded: " + data.get("sourceFindingsCount"));
                @SuppressWarnings("unchecked")
                Map<String, Object> adm = (Map<String, Object>) data.get("kubernetesAdmissionSummary");
                y = writeLine(cs, regular, 10, 55, y,
                        "Kubernetes Admissions: total=" + adm.get("totalInspected")
                                + ", allowed=" + adm.get("allowedCount") + ", denied=" + adm.get("deniedCount"));

                y -= 10;
                y = writeLine(cs, bold, 12, 50, y, "Container Artifact Evidence");
                @SuppressWarnings("unchecked")
                List<Map<String, Object>> arts = (List<Map<String, Object>>) data.get("artifacts");
                if (arts.isEmpty()) {
                    y = writeLine(cs, regular, 9, 55, y, "No container artifacts registered in this report scope.");
                } else {
                    for (Map<String, Object> a : arts) {
                        if (y < 90) break;
                        String line = truncate(String.valueOf(a.get("reference")), 62)
                                + " | Digest=" + a.get("digestStatus")
                                + " | Sig=" + a.get("signatureStatus")
                                + " | Prov=" + a.get("provenanceStatus")
                                + " | Auth=" + a.get("deploymentDecision");
                        y = writeLine(cs, regular, 8, 55, y, line);
                    }
                }

                y -= 12;
                y = writeLine(cs, bold, 12, 50, y, "Versioned Compliance Control Mapping");
                for (ComplianceControlStatus c : controls) {
                    if (y < 70) break;
                    y = writeLine(cs, bold, 9, 55, y,
                            c.framework() + " [" + c.controlId() + "] -> " + c.evidenceStatus());
                    y = writeLine(cs, regular, 8, 65, y,
                            truncate(c.controlTitle() + ": " + c.evidenceSummary(), 95));
                }
            }
            doc.save(baos);
            return baos.toByteArray();
        }
    }

    private byte[] renderCsvReport(
            UUID orgId,
            Project project,
            ContainerArtifactEntity artifact,
            List<ComplianceControlStatus> controls
    ) {
        StringBuilder sb = new StringBuilder();
        sb.append("Section,FrameworkOrType,Identifier,SeverityOrStatus,TitleOrControl,Details\n");
        for (ComplianceControlStatus c : controls) {
            sb.append(csvCell("COMPLIANCE")).append(',')
                    .append(csvCell(c.framework())).append(',')
                    .append(csvCell(c.controlId())).append(',')
                    .append(csvCell(c.evidenceStatus())).append(',')
                    .append(csvCell(c.controlTitle())).append(',')
                    .append(csvCell(c.evidenceSummary())).append('\n');
        }
        List<ContainerArtifactEntity> arts = artifact != null ? List.of(artifact)
                : artifactRepository.findAllByOrganizationIdOrderByCreatedAtDesc(orgId);
        for (ContainerArtifactEntity a : arts) {
            List<ArtifactFindingEntity> afs = artifactFindingRepository.findAllByArtifactIdOrderByCreatedAtDesc(a.getId());
            for (ArtifactFindingEntity f : afs) {
                sb.append(csvCell("ARTIFACT_FINDING")).append(',')
                        .append(csvCell(f.getType().name())).append(',')
                        .append(csvCell(f.getCve() != null ? f.getCve() : f.getDedupKey())).append(',')
                        .append(csvCell(f.getSeverity().name())).append(',')
                        .append(csvCell(f.getTitle())).append(',')
                        .append(csvCell(a.getRepositoryName() + " pkg=" + Objects.toString(f.getPackageName(), "-")))
                        .append('\n');
            }
        }
        if (project != null) {
            for (Finding f : findingRepository.findAllByOrganizationIdOrderByLastSeenAtDesc(orgId)) {
                if (!f.getProject().getId().equals(project.getId())) continue;
                sb.append(csvCell("SOURCE_FINDING")).append(',')
                        .append(csvCell(f.getType().name())).append(',')
                        .append(csvCell(f.getCve() != null ? f.getCve() : f.getFingerprint())).append(',')
                        .append(csvCell(f.getSeverity().name())).append(',')
                        .append(csvCell(f.getTitle())).append(',')
                        .append(csvCell(Objects.toString(f.getFilePath(), "-")))
                        .append('\n');
            }
        }
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Neutralizes Excel/Sheets CSV formula injection attacks (=, +, -, @, tab, CR).
     */
    public static String csvCell(String raw) {
        String s = raw == null ? "" : raw;
        if (!s.isEmpty()) {
            char first = s.charAt(0);
            if (first == '=' || first == '+' || first == '-' || first == '@' || first == '\t' || first == '\r') {
                s = "'" + s;
            }
        }
        return "\"" + s.replace("\"", "\"\"") + "\"";
    }

    private static float writeLine(PDPageContentStream cs, PDType1Font font, float size, float x, float y, String text) throws IOException {
        cs.beginText();
        cs.setFont(font, size);
        cs.newLineAtOffset(x, y);
        cs.showText(pdfSafe(text));
        cs.endText();
        return y - (size + 5);
    }

    private static String pdfSafe(String s) {
        if (s == null) return "";
        return s.replaceAll("[^\\x20-\\x7E]", " ");
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max - 3) + "...";
    }

    private static String sha256Hex(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }
}
