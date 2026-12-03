package com.deployshield.finding;

import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.intelligence.FirstEpssProvider;
import com.deployshield.intelligence.IntelligenceHealthService;
import com.deployshield.intelligence.KevCatalogEntryRepository;
import com.deployshield.intelligence.VulnerabilityMetadataRepository;
import com.deployshield.project.ProjectRepository;
import com.deployshield.sbom.DependencyType;
import com.deployshield.sbom.SbomArtifact;
import com.deployshield.sbom.SbomArtifactRepository;
import com.deployshield.sbom.SbomComponent;
import com.deployshield.sbom.SbomComponentRepository;
import com.deployshield.scanner.Scan;
import com.deployshield.scanner.ScanComparisonDto;
import com.deployshield.scanner.ScanComparisonService;
import com.deployshield.scanner.ScanLifecycleState;
import com.deployshield.scanner.ScanRepository;
import jakarta.persistence.criteria.Predicate;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Computes real PostgreSQL-backed vulnerability, intelligence, and SBOM analytics
 * without mock placeholders or premature contextual risk scores.
 */
@Service
public class SupplyChainAnalyticsService {

    private final FindingRepository findingRepository;
    private final ProjectRepository projectRepository;
    private final ScanRepository scanRepository;
    private final SbomArtifactRepository sbomArtifactRepository;
    private final SbomComponentRepository sbomComponentRepository;
    private final KevCatalogEntryRepository kevRepository;
    private final VulnerabilityMetadataRepository vulnMetadataRepository;
    private final IntelligenceHealthService intelligenceHealthService;
    private final ScanComparisonService comparisonService;

    public SupplyChainAnalyticsService(
            FindingRepository findingRepository,
            ProjectRepository projectRepository,
            ScanRepository scanRepository,
            SbomArtifactRepository sbomArtifactRepository,
            SbomComponentRepository sbomComponentRepository,
            KevCatalogEntryRepository kevRepository,
            VulnerabilityMetadataRepository vulnMetadataRepository,
            IntelligenceHealthService intelligenceHealthService,
            ScanComparisonService comparisonService
    ) {
        this.findingRepository = findingRepository;
        this.projectRepository = projectRepository;
        this.scanRepository = scanRepository;
        this.sbomArtifactRepository = sbomArtifactRepository;
        this.sbomComponentRepository = sbomComponentRepository;
        this.kevRepository = kevRepository;
        this.vulnMetadataRepository = vulnMetadataRepository;
        this.intelligenceHealthService = intelligenceHealthService;
        this.comparisonService = comparisonService;
    }

    @Transactional
    public AnalyticsDto computeAnalytics(DeployShieldPrincipal principal, UUID projectId, UUID scanId) {
        UUID orgId = principal.getOrganizationId();
        if (projectId != null) {
            projectRepository.findByIdAndOrganizationId(projectId, orgId)
                    .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
        }

        List<Finding> findings = findingRepository.findAll((root, q, cb) -> {
            List<Predicate> ps = new ArrayList<>();
            ps.add(cb.equal(root.get("organization").get("id"), orgId));
            if (projectId != null) ps.add(cb.equal(root.get("project").get("id"), projectId));
            if (scanId != null) ps.add(cb.equal(root.get("scan").get("id"), scanId));
            return cb.and(ps.toArray(Predicate[]::new));
        });

        Map<String, Long> sevMap = new LinkedHashMap<>();
        for (Severity s : Severity.values()) {
            sevMap.put(s.name(), 0L);
        }
        long cveCount = 0;
        long configCount = 0;
        long secretCount = 0;
        long fixAvail = 0;
        long noFix = 0;
        long fixUnavail = 0;

        for (Finding f : findings) {
            sevMap.compute(f.getSeverity().name(), (k, v) -> (v == null ? 0L : v) + 1L);
            if (f.getCve() != null && !f.getCve().isBlank()) cveCount++;
            if (f.getType() == FindingType.MISCONFIGURATION) configCount++;
            if (f.getType() == FindingType.SECRET) secretCount++;

            if (f.getType() == FindingType.VULNERABILITY) {
                if ("FIX_AVAILABLE".equals(f.getFixState()) || f.isFixAvailable()) {
                    fixAvail++;
                } else if ("NO_FIX_REPORTED".equals(f.getFixState())) {
                    noFix++;
                } else {
                    fixUnavail++;
                }
            }
        }

        List<String> distinctCves = findings.stream()
                .map(Finding::getCve)
                .filter(c -> c != null && !c.isBlank())
                .map(c -> c.trim().toUpperCase(Locale.ROOT))
                .distinct()
                .toList();

        long kevCount = 0;
        long epssCount = 0;
        if (!distinctCves.isEmpty()) {
            Set<String> kevSet = kevRepository.findAllByCveIdIn(distinctCves).stream()
                    .map(k -> k.getCveId().toUpperCase(Locale.ROOT))
                    .collect(Collectors.toSet());
            Set<String> epssSet = vulnMetadataRepository.findAllByCveIdIn(distinctCves).stream()
                    .filter(m -> FirstEpssProvider.KEY.equals(m.getProvider()) && m.getEpssScore() != null)
                    .map(m -> m.getCveId().toUpperCase(Locale.ROOT))
                    .collect(Collectors.toSet());
            for (Finding f : findings) {
                if (f.getCve() == null) continue;
                String u = f.getCve().trim().toUpperCase(Locale.ROOT);
                if (kevSet.contains(u)) kevCount++;
                if (epssSet.contains(u)) epssCount++;
            }
        }
        double epssCoverage = cveCount > 0 ? Math.round((epssCount * 1000.0) / cveCount) / 10.0 : 0.0;

        List<SbomComponent> comps = new ArrayList<>();
        if (scanId != null) {
            comps.addAll(sbomComponentRepository.findAllByScanIdOrderByNameAsc(scanId));
        } else if (projectId != null) {
            sbomArtifactRepository.findFirstByProjectIdAndOrganizationIdOrderByGeneratedAtDesc(projectId, orgId)
                    .ifPresent(a -> comps.addAll(sbomComponentRepository.findAllByScanIdOrderByNameAsc(a.getScanId())));
        } else {
            // Organization-wide latest SBOM artifact per project
            projectRepository.findAllByOrganizationIdOrderByUpdatedAtDesc(orgId).forEach(p ->
                    sbomArtifactRepository.findFirstByProjectIdAndOrganizationIdOrderByGeneratedAtDesc(p.getId(), orgId)
                            .ifPresent(a -> comps.addAll(sbomComponentRepository.findAllByScanIdOrderByNameAsc(a.getScanId()))));
        }

        long vulnComps = comps.stream().filter(c -> c.getVulnerabilitiesCount() > 0).count();
        long directDeps = comps.stream().filter(c -> c.getDependencyType() == DependencyType.DIRECT).count();
        long transDeps = comps.stream().filter(c -> c.getDependencyType() == DependencyType.TRANSITIVE).count();
        long unkDeps = comps.stream().filter(c -> c.getDependencyType() == DependencyType.UNKNOWN).count();
        long unkLic = comps.stream().filter(c -> "Unknown".equalsIgnoreCase(c.getLicense())).count();

        List<Scan> scans = projectId != null
                ? scanRepository.findAllByProjectIdAndOrganizationIdOrderByStartedAtDesc(projectId, orgId)
                : scanRepository.findAllByOrganizationIdOrderByStartedAtDesc(orgId);

        List<Scan> completedScans = scans.stream()
                .filter(s -> s.getLifecycleState() == ScanLifecycleState.COMPLETED)
                .sorted(Comparator.comparing(Scan::getStartedAt))
                .toList();

        List<AnalyticsDto.HistoricalTrendPoint> trends = completedScans.stream()
                .map(s -> new AnalyticsDto.HistoricalTrendPoint(
                        s.getId().toString(),
                        s.getProjectId().toString(),
                        s.getProject().getName(),
                        s.getCompletedAt() != null ? s.getCompletedAt().toString() : s.getStartedAt().toString(),
                        s.getFindingsCount(),
                        s.getCriticalCount(),
                        s.getHighCount(),
                        s.getMediumCount(),
                        s.getLowCount(),
                        s.getInfoCount()
                ))
                .toList();

        AnalyticsDto.ComparisonSnapshot latestCmp = null;
        if (projectId != null && completedScans.size() >= 2) {
            Scan prev = completedScans.get(completedScans.size() - 2);
            Scan latest = completedScans.get(completedScans.size() - 1);
            ScanComparisonDto cmp = comparisonService.compareScans(principal, projectId, prev.getId(), latest.getId());
            latestCmp = new AnalyticsDto.ComparisonSnapshot(
                    prev.getId().toString(),
                    latest.getId().toString(),
                    cmp.newFindingsCount(),
                    cmp.persistentFindingsCount(),
                    cmp.noLongerDetectedCount(),
                    cmp.comparisonIncomplete()
            );
        }

        String scope = scanId != null ? "SCAN" : (projectId != null ? "PROJECT" : "ORGANIZATION");
        return new AnalyticsDto(
                scope,
                projectId != null ? projectId.toString() : null,
                scanId != null ? scanId.toString() : null,
                findings.size(),
                sevMap,
                cveCount,
                configCount,
                secretCount,
                kevCount,
                intelligenceHealthService.kevCatalogFreshnessStatus(),
                epssCount,
                epssCoverage,
                fixAvail,
                noFix,
                fixUnavail,
                comps.size(),
                vulnComps,
                directDeps,
                transDeps,
                unkDeps,
                unkLic,
                latestCmp,
                trends
        );
    }
}
