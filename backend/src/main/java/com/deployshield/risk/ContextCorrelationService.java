package com.deployshield.risk;

import com.deployshield.finding.Finding;
import com.deployshield.sbom.SbomComponent;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Component;

/**
 * Links findings, SBOM components, and statically extracted deployment manifest evidence.
 * Explicitly flags AMBIGUOUS correlations when multiple unrelated services coexist without clear ownership.
 */
@Component
public class ContextCorrelationService {

    public List<FindingContextCorrelationEntity> correlateScanFindings(
            UUID organizationId,
            UUID projectId,
            UUID scanId,
            List<Finding> findings,
            List<SbomComponent> sbomComponents,
            List<DeploymentEvidenceEntity> evidenceList
    ) {
        List<FindingContextCorrelationEntity> correlations = new ArrayList<>();
        if (findings.isEmpty()) {
            return correlations;
        }

        Map<String, SbomComponent> compByName = new LinkedHashMap<>();
        for (SbomComponent c : sbomComponents) {
            if (c.getName() != null) {
                compByName.putIfAbsent(c.getName().toLowerCase(Locale.ROOT), c);
            }
        }

        Set<String> distinctServices = new LinkedHashSet<>();
        for (DeploymentEvidenceEntity ev : evidenceList) {
            if (ev.getServiceName() != null && !ev.getServiceName().isBlank()) {
                distinctServices.add(ev.getServiceName().toLowerCase(Locale.ROOT));
            }
        }

        for (Finding f : findings) {
            UUID sbomCompId = null;
            if (f.getPackageName() != null) {
                SbomComponent comp = compByName.get(f.getPackageName().toLowerCase(Locale.ROOT));
                if (comp != null) {
                    sbomCompId = comp.getId();
                }
            }

            String fPath = f.getFilePath() != null ? f.getFilePath().replace('\\', '/').toLowerCase(Locale.ROOT) : "";
            String fDir = parentDir(fPath);

            List<DeploymentEvidenceEntity> exactFileMatches = new ArrayList<>();
            List<DeploymentEvidenceEntity> directoryMatches = new ArrayList<>();
            List<DeploymentEvidenceEntity> serviceNameMatches = new ArrayList<>();

            for (DeploymentEvidenceEntity ev : evidenceList) {
                String evPath = ev.getFilePath() != null ? ev.getFilePath().replace('\\', '/').toLowerCase(Locale.ROOT) : "";
                String evDir = parentDir(evPath);
                String evSvc = ev.getServiceName() != null ? ev.getServiceName().toLowerCase(Locale.ROOT) : "";

                if (!fPath.isEmpty() && fPath.equals(evPath)) {
                    exactFileMatches.add(ev);
                } else if (!fDir.isEmpty() && !evDir.isEmpty() && fDir.equals(evDir)) {
                    directoryMatches.add(ev);
                } else if (!evSvc.isBlank() && !fPath.isEmpty() && fPath.contains(evSvc)) {
                    serviceNameMatches.add(ev);
                }
            }

            if (!exactFileMatches.isEmpty()) {
                for (DeploymentEvidenceEntity ev : exactFileMatches) {
                    correlations.add(new FindingContextCorrelationEntity(
                            organizationId, projectId, scanId, f.getId(), sbomCompId,
                            ev.getServiceName(), ev.getId(), "DIRECT_FILE_PATH", "HIGH",
                            "Finding file matches deployment manifest path " + ev.getFilePath()
                    ));
                }
            } else if (!directoryMatches.isEmpty()) {
                for (DeploymentEvidenceEntity ev : directoryMatches) {
                    correlations.add(new FindingContextCorrelationEntity(
                            organizationId, projectId, scanId, f.getId(), sbomCompId,
                            ev.getServiceName(), ev.getId(), "SERVICE_DIRECTORY_PROXIMITY", "HIGH",
                            "Finding shares service directory with " + ev.getFilePath()
                    ));
                }
            } else if (!serviceNameMatches.isEmpty()) {
                for (DeploymentEvidenceEntity ev : serviceNameMatches) {
                    correlations.add(new FindingContextCorrelationEntity(
                            organizationId, projectId, scanId, f.getId(), sbomCompId,
                            ev.getServiceName(), ev.getId(), "SERVICE_NAME_MATCH", "MEDIUM",
                            "Finding path references service '" + ev.getServiceName() + "'"
                    ));
                }
            } else if (!evidenceList.isEmpty()) {
                String confidence = distinctServices.size() > 1 ? "AMBIGUOUS" : "MEDIUM";
                String method = distinctServices.size() > 1 ? "PROJECT_SHARED_AMBIGUOUS" : "SINGLE_WORKLOAD_INFERRED";
                String rationale = distinctServices.size() > 1
                        ? "Multiple deployment services (" + String.join(", ", distinctServices)
                          + ") exist in project without explicit manifest-to-package mapping"
                        : "Single deployment workload context applied at project level";
                for (DeploymentEvidenceEntity ev : evidenceList) {
                    correlations.add(new FindingContextCorrelationEntity(
                            organizationId, projectId, scanId, f.getId(), sbomCompId,
                            ev.getServiceName(), ev.getId(), method, confidence, rationale
                    ));
                }
            } else if (sbomCompId != null) {
                correlations.add(new FindingContextCorrelationEntity(
                        organizationId, projectId, scanId, f.getId(), sbomCompId,
                        null, null, "SBOM_COMPONENT_ONLY", "MEDIUM",
                        "Matched SBOM component '" + f.getPackageName() + "'; no static deployment manifest evidence found"
                ));
            }
        }

        return correlations;
    }

    private static String parentDir(String path) {
        int idx = path.lastIndexOf('/');
        return idx > 0 ? path.substring(0, idx) : "";
    }
}
