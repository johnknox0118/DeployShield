package com.deployshield.finding;

import static org.assertj.core.api.Assertions.assertThat;

import com.deployshield.common.Environment;
import com.deployshield.organization.Organization;
import com.deployshield.project.Project;
import com.deployshield.project.RepoType;
import com.deployshield.scanner.Scan;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class FindingNormalizerAndDeduplicatorTest {

    private final FindingNormalizerAndDeduplicator normalizer =
            new FindingNormalizerAndDeduplicator(new ObjectMapper());

    @Test
    void deduplicatesEquivalentConfigConditionsAndPreservesDistinctFindings() {
        Organization org = new Organization("Org", "org");
        User user = new User(org, "Dev", "dev@example.com", "hash", Role.DEVELOPER);
        Project project = new Project(org, user, "app", null, Environment.PRODUCTION, RepoType.ZIP, "Docker");
        Scan scan = new Scan(org, project, null, user, Environment.PRODUCTION, "Production", "Misconfigurations", null);
        UUID sourceId = UUID.randomUUID();
        Instant now = Instant.now();

        NormalizedFindingCandidate trivyDockerUser = new NormalizedFindingCandidate(
                "Root user in Dockerfile", "desc", FindingType.MISCONFIGURATION, Severity.HIGH, "HIGH",
                "Trivy 0.77.0", "trivy", "0.77.0", "AVD-DS-0002", "Dockerfile", "Dockerfile",
                1, 1, null, "AVD-DS-0002", null, null, null, true, "Specify non-root user", "Add USER", List.of(), null
        );
        NormalizedFindingCandidate customDockerUser = new NormalizedFindingCandidate(
                "Dockerfile final stage lacks USER", "desc", FindingType.MISCONFIGURATION, Severity.MEDIUM, "MEDIUM",
                "deployshield-static-rules v1.0.0", "deployshield-static-rules", "1.0.0", "DS-DOCKER-002",
                "Dockerfile", "Dockerfile", 1, 1, null, "DS-DOCKER-002", null, null, null, false, "No USER", "Add USER", List.of(), null
        );
        NormalizedFindingCandidate vulnPkgA = new NormalizedFindingCandidate(
                "CVE-2025-1111 in pkg-a", "desc", FindingType.VULNERABILITY, Severity.HIGH, "HIGH",
                "Trivy 0.77.0", "trivy", "0.77.0", "CVE-2025-1111", "requirements.txt", "requirements.txt",
                null, null, "CVE-2025-1111", null, "pkg-a", "1.0.0", "1.0.1", true, "ev", "upgrade", List.of(), null
        );
        NormalizedFindingCandidate vulnPkgB = new NormalizedFindingCandidate(
                "CVE-2025-1111 in pkg-b", "desc", FindingType.VULNERABILITY, Severity.HIGH, "HIGH",
                "Trivy 0.77.0", "trivy", "0.77.0", "CVE-2025-1111", "package-lock.json", "package-lock.json",
                null, null, "CVE-2025-1111", null, "pkg-b", "2.0.0", "2.0.1", true, "ev", "upgrade", List.of(), null
        );

        List<Finding> out = normalizer.deduplicateAndBuild(
                project, scan, sourceId, Environment.PRODUCTION, now,
                List.of(trivyDockerUser, customDockerUser, vulnPkgA, vulnPkgB),
                Map.of()
        );

        assertThat(out).hasSize(3);
        Finding mergedConfig = out.stream().filter(f -> f.getType() == FindingType.MISCONFIGURATION).findFirst().orElseThrow();
        assertThat(mergedConfig.getSource()).contains("deployshield-static-rules");
        assertThat(mergedConfig.getConfidenceNote()).contains("deduplicated");
        assertThat(out.stream().filter(f -> f.getType() == FindingType.VULNERABILITY).count()).isEqualTo(2);
    }

    @Test
    void computesDeterministicFingerprintsAndNormalizesUnknownSeverity() {
        assertThat(FindingNormalizerAndDeduplicator.normalizeSeverity("NEGLIGIBLE")).isEqualTo(Severity.INFO);
        assertThat(FindingNormalizerAndDeduplicator.normalizeSeverity("WEIRD_VALUE")).isEqualTo(Severity.UNKNOWN);

        UUID sourceId = UUID.randomUUID();
        NormalizedFindingCandidate c = new NormalizedFindingCandidate(
                "t", "d", FindingType.VULNERABILITY, Severity.HIGH, "HIGH",
                "Trivy", "trivy", "0.77.0", "CVE-2024-9999", "pom.xml", "./pom.xml",
                null, null, "CVE-2024-9999", null, "foo", "1.0", "1.1", true, "ev", "fix", List.of(), null
        );
        String fp1 = normalizer.computeFingerprint(sourceId, c);
        String fp2 = normalizer.computeFingerprint(sourceId, c);
        assertThat(fp1).isEqualTo(fp2).hasSize(64);
    }
}
