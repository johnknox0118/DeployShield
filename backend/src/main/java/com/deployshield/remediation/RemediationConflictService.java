package com.deployshield.remediation;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;

/**
 * Detects duplicate, overlapping, prerequisite, and mutually exclusive relationships among remediation actions
 * so combined simulations recalculate safely without double-counting.
 */
@Service
public class RemediationConflictService {

    public record ConflictCheckOutcome(
            List<RemediationRecommendationEntity> executableOrder,
            List<String> conflictDescriptions
    ) {
    }

    public List<RemediationActionDependencyEntity> buildDependencies(
            UUID organizationId,
            UUID projectId,
            UUID scanId,
            List<RemediationRecommendationEntity> recommendations,
            Instant now
    ) {
        List<RemediationActionDependencyEntity> deps = new ArrayList<>();
        for (int i = 0; i < recommendations.size(); i++) {
            RemediationRecommendationEntity a = recommendations.get(i);
            for (int j = i + 1; j < recommendations.size(); j++) {
                RemediationRecommendationEntity b = recommendations.get(j);

                // Shared dependency / component overlaps (e.g., multiple CVEs on same package)
                if (a.getComponentName() != null && b.getComponentName() != null
                        && a.getComponentName().equalsIgnoreCase(b.getComponentName())
                        && a.getFindingCategory().equals(b.getFindingCategory())) {
                    if (a.getActionType() != b.getActionType()
                            && ((a.getActionType() == RemediationActionType.UPGRADE_COMPONENT && b.getActionType() == RemediationActionType.REMOVE_UNUSED_DEPENDENCY)
                                || (b.getActionType() == RemediationActionType.UPGRADE_COMPONENT && a.getActionType() == RemediationActionType.REMOVE_UNUSED_DEPENDENCY))) {
                        deps.add(new RemediationActionDependencyEntity(
                                organizationId, projectId, scanId, a.getId(), b.getId(),
                                RemediationDependencyType.CONFLICTS_WITH,
                                "Upgrading and removing the same component '" + a.getComponentName() + "' are mutually exclusive.",
                                now
                        ));
                    } else if (a.getFindingId().equals(b.getFindingId())) {
                        deps.add(new RemediationActionDependencyEntity(
                                organizationId, projectId, scanId, a.getId(), b.getId(),
                                RemediationDependencyType.DUPLICATES,
                                "Both recommendations address the exact same finding ID.",
                                now
                        ));
                    } else {
                        deps.add(new RemediationActionDependencyEntity(
                                organizationId, projectId, scanId, a.getId(), b.getId(),
                                RemediationDependencyType.OVERLAPS_WITH,
                                "Shared component target '" + a.getComponentName() + "' across multiple vulnerability findings.",
                                now
                        ));
                    }
                    continue;
                }

                // Conflicting file-level manifest actions on identical file & action type
                if (a.getAffectedFile() != null && a.getAffectedFile().equalsIgnoreCase(b.getAffectedFile())
                        && a.getActionType() == b.getActionType()
                        && !a.getFindingId().equals(b.getFindingId())) {
                    deps.add(new RemediationActionDependencyEntity(
                            organizationId, projectId, scanId, a.getId(), b.getId(),
                            RemediationDependencyType.OVERLAPS_WITH,
                            "Multiple actions target '" + a.getAffectedFile() + "' (" + a.getActionType() + ").",
                            now
                    ));
                }

                // Removing secret vs rotating secret prerequisite relationship
                if ((a.getActionType() == RemediationActionType.REMOVE_HARDCODED_SECRET && b.getActionType() == RemediationActionType.ROTATE_CREDENTIAL)
                        || (b.getActionType() == RemediationActionType.REMOVE_HARDCODED_SECRET && a.getActionType() == RemediationActionType.ROTATE_CREDENTIAL)) {
                    deps.add(new RemediationActionDependencyEntity(
                            organizationId, projectId, scanId, a.getId(), b.getId(),
                            RemediationDependencyType.REQUIRES,
                            "Removing a hardcoded secret requires external credential revocation and rotation.",
                            now
                    ));
                }
            }
        }
        return deps;
    }

    public ConflictCheckOutcome resolveForSimulation(
            List<RemediationRecommendationEntity> selected,
            List<RemediationActionDependencyEntity> knownDeps
    ) {
        Map<UUID, RemediationRecommendationEntity> byId = new LinkedHashMap<>();
        for (var r : selected) byId.put(r.getId(), r);

        List<RemediationRecommendationEntity> accepted = new ArrayList<>();
        List<String> conflicts = new ArrayList<>();

        for (RemediationRecommendationEntity candidate : selected) {
            boolean skipped = false;
            for (RemediationRecommendationEntity existing : accepted) {
                for (RemediationActionDependencyEntity dep : knownDeps) {
                    boolean pair = (dep.getSourceRecommendationId().equals(candidate.getId()) && dep.getTargetRecommendationId().equals(existing.getId()))
                            || (dep.getTargetRecommendationId().equals(candidate.getId()) && dep.getSourceRecommendationId().equals(existing.getId()));
                    if (!pair) continue;

                    if (dep.getRelationType() == RemediationDependencyType.CONFLICTS_WITH) {
                        conflicts.add("Conflict: '" + candidate.getTitle() + "' conflicts with '" + existing.getTitle() + "' (" + dep.getReason() + ")");
                        skipped = true;
                        break;
                    }
                    if (dep.getRelationType() == RemediationDependencyType.DUPLICATES) {
                        conflicts.add("Duplicate suppressed: '" + candidate.getTitle() + "' duplicates '" + existing.getTitle() + "'");
                        skipped = true;
                        break;
                    }
                }
                if (skipped) break;
                // Fallback semantic conflict check even when DB dependency rows aren't pre-populated (e.g., synthetic tests)
                if (candidate.getComponentName() != null && existing.getComponentName() != null
                        && candidate.getComponentName().equalsIgnoreCase(existing.getComponentName())
                        && ((candidate.getActionType() == RemediationActionType.UPGRADE_COMPONENT && existing.getActionType() == RemediationActionType.REMOVE_UNUSED_DEPENDENCY)
                            || (existing.getActionType() == RemediationActionType.UPGRADE_COMPONENT && candidate.getActionType() == RemediationActionType.REMOVE_UNUSED_DEPENDENCY))) {
                    conflicts.add("Conflict: cannot both upgrade and remove component '" + candidate.getComponentName() + "'");
                    skipped = true;
                    break;
                }
            }
            if (!skipped) {
                accepted.add(candidate);
            }
        }
        return new ConflictCheckOutcome(accepted, conflicts);
    }
}
