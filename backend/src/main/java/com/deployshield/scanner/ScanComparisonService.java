package com.deployshield.scanner;

import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingRepository;
import com.deployshield.project.SourceStorageService;
import com.deployshield.sbom.SbomComponent;
import com.deployshield.sbom.SbomComponentRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Compares two same-project scans using source-revision-independent comparison identities
 * while distinguishing "no longer detected" from verified remediation and flagging failed/incomplete scans.
 */
@Service
public class ScanComparisonService {

    private final ScanRepository scanRepository;
    private final FindingRepository findingRepository;
    private final SbomComponentRepository componentRepository;
    private final ScanComparisonRepository comparisonRepository;
    private final ObjectMapper objectMapper;

    public ScanComparisonService(
            ScanRepository scanRepository,
            FindingRepository findingRepository,
            SbomComponentRepository componentRepository,
            ScanComparisonRepository comparisonRepository,
            ObjectMapper objectMapper
    ) {
        this.scanRepository = scanRepository;
        this.findingRepository = findingRepository;
        this.componentRepository = componentRepository;
        this.comparisonRepository = comparisonRepository;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public ScanComparisonDto compareScans(
            DeployShieldPrincipal principal,
            UUID projectId,
            UUID baselineScanId,
            UUID targetScanId
    ) {
        if (baselineScanId.equals(targetScanId)) {
            throw new BadRequestException("SAME_SCAN_COMPARISON", "Baseline and target scan IDs must differ.");
        }
        Scan baseline = scanRepository.findByIdAndOrganizationId(baselineScanId, principal.getOrganizationId())
                .filter(s -> s.getProjectId().equals(projectId))
                .orElseThrow(() -> new ResourceNotFoundException("Baseline scan not found for project."));
        Scan target = scanRepository.findByIdAndOrganizationId(targetScanId, principal.getOrganizationId())
                .filter(s -> s.getProjectId().equals(projectId))
                .orElseThrow(() -> new ResourceNotFoundException("Target scan not found for project."));

        List<String> limitations = new ArrayList<>();
        boolean targetCompleted = target.getLifecycleState() == ScanLifecycleState.COMPLETED;
        boolean baselineCompleted = baseline.getLifecycleState() == ScanLifecycleState.COMPLETED;
        boolean incomplete = !targetCompleted || !baselineCompleted;

        if (!baselineCompleted) {
            limitations.add("Baseline scan did not complete (" + baseline.getLifecycleState() + "); baseline coverage may be partial.");
        }
        if (!targetCompleted) {
            limitations.add("Target scan did not complete (" + target.getLifecycleState() + "); absent findings are NOT classified as resolved.");
        }

        Set<String> baseScanners = splitScanners(baseline.getScannersCsv());
        Set<String> targetScanners = splitScanners(target.getScannersCsv());
        if (!baseScanners.equals(targetScanners)) {
            incomplete = true;
            limitations.add("Scanner scope differs (baseline: " + baseline.getScannersCsv()
                    + "; target: " + target.getScannersCsv() + "). Findings from omitted scanners cannot be marked no longer detected.");
        }
        if (!Objects.equals(baseline.getScannerVersion(), target.getScannerVersion())) {
            limitations.add("Scanner version changed between scans ("
                    + safeStr(baseline.getScannerVersion()) + " -> " + safeStr(target.getScannerVersion()) + ").");
        }
        if (!Objects.equals(baseline.getDbVersion(), target.getDbVersion())) {
            limitations.add("Vulnerability DB snapshot changed ("
                    + safeStr(baseline.getDbVersion()) + " -> " + safeStr(target.getDbVersion()) + ").");
        }
        if (!Objects.equals(baseline.getSourceId(), target.getSourceId())) {
            limitations.add("Scans ran against different source revisions/uploads; comparison uses source-independent comparison keys.");
        }

        List<Finding> baseFindings = findingRepository.findAllByProjectIdAndScanIdOrderByCreatedAtAsc(projectId, baseline.getId());
        List<Finding> targetFindings = findingRepository.findAllByProjectIdAndScanIdOrderByCreatedAtAsc(projectId, target.getId());

        Map<String, Finding> baseByKey = indexByComparisonKey(baseFindings);
        Map<String, Finding> targetByKey = indexByComparisonKey(targetFindings);

        List<ScanComparisonDto.ComparedFindingItem> newlyDetected = new ArrayList<>();
        List<ScanComparisonDto.ComparedFindingItem> persistent = new ArrayList<>();
        List<ScanComparisonDto.ComparedFindingItem> noLongerDetected = new ArrayList<>();
        List<ScanComparisonDto.ComparedFindingChange> changed = new ArrayList<>();

        for (Map.Entry<String, Finding> e : targetByKey.entrySet()) {
            Finding tf = e.getValue();
            Finding bf = baseByKey.get(e.getKey());
            if (bf == null) {
                newlyDetected.add(toComparedItem(tf, e.getKey(), "Newly detected in target scan."));
            } else {
                persistent.add(toComparedItem(tf, e.getKey(), null));
                boolean sevChanged = bf.getSeverity() != tf.getSeverity();
                boolean verChanged = !Objects.equals(bf.getInstalledVersion(), tf.getInstalledVersion());
                boolean evidChanged = !Objects.equals(bf.getEvidence(), tf.getEvidence());
                if (sevChanged || verChanged || evidChanged) {
                    changed.add(new ScanComparisonDto.ComparedFindingChange(
                            e.getKey(),
                            tf.getTitle(),
                            tf.getCve(),
                            bf.getSeverity().name(),
                            tf.getSeverity().name(),
                            bf.getInstalledVersion(),
                            tf.getInstalledVersion(),
                            sevChanged,
                            verChanged,
                            evidChanged
                    ));
                }
            }
        }

        for (Map.Entry<String, Finding> e : baseByKey.entrySet()) {
            if (!targetByKey.containsKey(e.getKey())) {
                Finding bf = e.getValue();
                if (!targetCompleted || !scannerScopeCovers(targetScanners, bf)) {
                    continue;
                }
                noLongerDetected.add(toComparedItem(bf, e.getKey(),
                        "No longer detected in target scan (distinct from confirmed remediation unless manually verified)."));
            }
        }

        // SBOM component diff
        List<SbomComponent> baseComps = componentRepository.findAllByScanIdOrderByNameAsc(baseline.getId());
        List<SbomComponent> targetComps = componentRepository.findAllByScanIdOrderByNameAsc(target.getId());

        Map<String, SbomComponent> baseCompMap = new LinkedHashMap<>();
        baseComps.forEach(c -> baseCompMap.putIfAbsent(compIdentityKey(c), c));
        Map<String, SbomComponent> targetCompMap = new LinkedHashMap<>();
        targetComps.forEach(c -> targetCompMap.putIfAbsent(compIdentityKey(c), c));

        List<ScanComparisonDto.ComponentDiffItem> addedComps = new ArrayList<>();
        List<ScanComparisonDto.ComponentDiffItem> removedComps = new ArrayList<>();
        List<ScanComparisonDto.ComponentVersionChange> updatedComps = new ArrayList<>();

        for (Map.Entry<String, SbomComponent> e : targetCompMap.entrySet()) {
            SbomComponent tc = e.getValue();
            SbomComponent bc = baseCompMap.get(e.getKey());
            if (bc == null) {
                addedComps.add(new ScanComparisonDto.ComponentDiffItem(tc.getName(), tc.getVersion(), tc.getEcosystem(), tc.getPurl()));
            } else if (!Objects.equals(bc.getVersion(), tc.getVersion())) {
                updatedComps.add(new ScanComparisonDto.ComponentVersionChange(
                        tc.getName(), tc.getEcosystem(), bc.getVersion(), tc.getVersion()));
            }
        }
        if (targetCompleted && targetScanners.contains("SBOM") && baseScanners.contains("SBOM")) {
            for (Map.Entry<String, SbomComponent> e : baseCompMap.entrySet()) {
                if (!targetCompMap.containsKey(e.getKey())) {
                    SbomComponent bc = e.getValue();
                    removedComps.add(new ScanComparisonDto.ComponentDiffItem(bc.getName(), bc.getVersion(), bc.getEcosystem(), bc.getPurl()));
                }
            }
        } else if (!baseComps.isEmpty() || !targetComps.isEmpty()) {
            if (!targetCompleted) {
                limitations.add("Target scan did not complete; removed SBOM components cannot be confirmed.");
            }
        }

        ScanComparisonDto dto = new ScanComparisonDto(
                projectId.toString(),
                toMeta(baseline),
                toMeta(target),
                incomplete,
                limitations,
                newlyDetected.size(),
                noLongerDetected.size(),
                persistent.size(),
                changed.size(),
                addedComps.size(),
                removedComps.size(),
                updatedComps.size(),
                newlyDetected,
                noLongerDetected,
                persistent,
                changed,
                addedComps,
                removedComps,
                updatedComps
        );

        saveComparisonSnapshot(principal, projectId, baseline.getId(), target.getId(), dto);
        return dto;
    }

    private void saveComparisonSnapshot(
            DeployShieldPrincipal principal,
            UUID projectId,
            UUID baselineId,
            UUID targetId,
            ScanComparisonDto dto
    ) {
        if (comparisonRepository.findByProjectIdAndBaselineScanIdAndTargetScanId(projectId, baselineId, targetId).isPresent()) {
            return;
        }
        try {
            String summaryJson = objectMapper.writeValueAsString(Map.of(
                    "new", dto.newFindingsCount(),
                    "noLongerDetected", dto.noLongerDetectedCount(),
                    "persistent", dto.persistentFindingsCount(),
                    "changed", dto.changedFindingsCount(),
                    "incomplete", dto.comparisonIncomplete()
            ));
            String limitationsJson = objectMapper.writeValueAsString(dto.limitations());
            comparisonRepository.save(new ScanComparisonEntity(
                    principal.getOrganizationId(),
                    projectId,
                    baselineId,
                    targetId,
                    principal.getUserId(),
                    dto.newFindingsCount(),
                    dto.noLongerDetectedCount(),
                    dto.persistentFindingsCount(),
                    dto.changedFindingsCount(),
                    dto.addedComponentsCount(),
                    dto.removedComponentsCount(),
                    dto.updatedComponentsCount(),
                    summaryJson,
                    limitationsJson,
                    Instant.now()
            ));
        } catch (Exception ignored) {
        }
    }

    private static Map<String, Finding> indexByComparisonKey(List<Finding> findings) {
        Map<String, Finding> map = new LinkedHashMap<>();
        for (Finding f : findings) {
            String key = resolveComparisonKey(f);
            map.putIfAbsent(key, f);
        }
        return map;
    }

    static String resolveComparisonKey(Finding f) {
        if (f.getComparisonKey() != null && !f.getComparisonKey().isBlank()) {
            return f.getComparisonKey();
        }
        String raw = f.getType().name() + "|"
                + safeStr(f.getFilePath()) + "|"
                + safeStr(f.getCve() != null ? f.getCve() : f.getRuleId()) + "|"
                + safeStr(f.getPackageName());
        return SourceStorageService.sha256Hex(raw.getBytes(StandardCharsets.UTF_8));
    }

    private static String compIdentityKey(SbomComponent c) {
        return c.getEcosystem().toLowerCase(Locale.ROOT) + "|"
                + (c.getGroupName() != null ? c.getGroupName().toLowerCase(Locale.ROOT) : "-")
                + "|" + c.getName().toLowerCase(Locale.ROOT);
    }

    private static boolean scannerScopeCovers(Set<String> targetScanners, Finding f) {
        return switch (f.getType()) {
            case VULNERABILITY -> targetScanners.contains("VULNERABILITIES");
            case MISCONFIGURATION -> targetScanners.contains("MISCONFIGURATIONS");
            case SECRET -> targetScanners.contains("SECRETS");
            default -> true;
        };
    }

    private static Set<String> splitScanners(String csv) {
        if (csv == null || csv.isBlank()) return Set.of();
        return Arrays.stream(csv.split(","))
                .map(s -> s.trim().toUpperCase(Locale.ROOT))
                .filter(s -> !s.isBlank())
                .collect(Collectors.toCollection(LinkedHashSet::new));
    }

    private static ScanComparisonDto.ScanSnapshotMeta toMeta(Scan s) {
        return new ScanComparisonDto.ScanSnapshotMeta(
                s.getId().toString(),
                s.getStatus().name(),
                s.getLifecycleState().name(),
                s.getStartedAt().toString(),
                s.getCompletedAt() != null ? s.getCompletedAt().toString() : null,
                s.getScannersCsv(),
                s.getScannerVersion(),
                s.getDbVersion(),
                s.getSourceId() != null ? s.getSourceId().toString() : null,
                s.getSourceSha256(),
                s.getFindingsCount()
        );
    }

    private static ScanComparisonDto.ComparedFindingItem toComparedItem(Finding f, String key, String note) {
        return new ScanComparisonDto.ComparedFindingItem(
                f.getId().toString(),
                key,
                f.getTitle(),
                f.getType().name(),
                f.getSeverity().name(),
                f.getCve(),
                f.getRuleId(),
                f.getPackageName(),
                f.getInstalledVersion(),
                f.getFilePath(),
                note
        );
    }

    private static String safeStr(String s) {
        return s == null ? "unknown" : s;
    }
}
