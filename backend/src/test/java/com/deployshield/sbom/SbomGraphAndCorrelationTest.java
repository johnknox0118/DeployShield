package com.deployshield.sbom;

import static org.assertj.core.api.Assertions.assertThat;

import com.deployshield.common.Environment;
import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingType;
import com.deployshield.finding.Severity;
import com.deployshield.organization.Organization;
import com.deployshield.project.Project;
import com.deployshield.project.RepoType;
import com.deployshield.scanner.Scan;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.test.util.ReflectionTestUtils;

class SbomGraphAndCorrelationTest {

    @Test
    void packageIdentityPreservesEcosystemBoundariesAndNormalizesPurls() {
        PackageIdentityRepository repo = Mockito.mock(PackageIdentityRepository.class);
        PackageIdentityService service = new PackageIdentityService(repo);

        PackageIdentityService.ParsedCoordinate npmYaml = service.normalize(
                "pkg:npm/%40acme/yaml@2.1.1", "npm", null, "yaml", "2.1.1");
        PackageIdentityService.ParsedCoordinate pypiYaml = service.normalize(
                "pkg:pypi/Yaml_Core@5.3.1", "pypi", null, "Yaml_Core", "5.3.1");
        PackageIdentityService.ParsedCoordinate mavenLog4j = service.normalize(
                null, "maven", "org.apache.logging.log4j", "log4j-core", "2.14.1");
        PackageIdentityService.ParsedCoordinate incomplete = service.normalize(
                null, null, null, "mystery-pkg", null);

        assertThat(npmYaml.ecosystem()).isEqualTo("npm");
        assertThat(npmYaml.namespaceName()).isEqualTo("@acme");
        assertThat(pypiYaml.ecosystem()).isEqualTo("pypi");
        assertThat(pypiYaml.canonicalKey()).contains("|yaml-core|");
        assertThat(PackageIdentityService.normalizePackageName("pypi", null, "Yaml_Core")).isEqualTo("yaml-core");
        assertThat(npmYaml.canonicalKey()).isNotEqualTo(pypiYaml.canonicalKey());
        assertThat(mavenLog4j.confidence()).isEqualTo("EXACT_COORDINATE");
        assertThat(incomplete.confidence()).isEqualTo("INCOMPLETE");
    }

    @Test
    void correlationMatchesByPurlWithoutCrossEcosystemGuessing() {
        ComponentVulnerabilityRepository repo = Mockito.mock(ComponentVulnerabilityRepository.class);
        VulnerabilityCorrelationService service = new VulnerabilityCorrelationService(repo);

        Organization org = new Organization("Test Org", "test-org");
        ReflectionTestUtils.setField(org, "id", UUID.randomUUID());
        User user = new User(org, "Dev", "dev@example.test", "hash", Role.DEVELOPER);
        ReflectionTestUtils.setField(user, "id", UUID.randomUUID());
        Project proj = new Project(org, user, "corr-proj", null, Environment.PRODUCTION, RepoType.ZIP, "Java");
        ReflectionTestUtils.setField(proj, "id", UUID.randomUUID());
        Scan scan = new Scan(org, proj, null, user, Environment.PRODUCTION, "DEFAULT", "TRIVY,SBOM", "sha");
        ReflectionTestUtils.setField(scan, "id", UUID.randomUUID());

        SbomComponent npmPkg = new SbomComponent(
                proj, scan, "yaml", "2.1.1", "npm", DependencyType.DIRECT, "ISC", 0, "Not affected", null);
        ReflectionTestUtils.setField(npmPkg, "id", UUID.randomUUID());
        npmPkg.setPurl("pkg:npm/yaml@2.1.1");

        SbomComponent pypiPkg = new SbomComponent(
                proj, scan, "yaml", "5.3.1", "pypi", DependencyType.DIRECT, "MIT", 0, "Not affected", null);
        ReflectionTestUtils.setField(pypiPkg, "id", UUID.randomUUID());
        pypiPkg.setPurl("pkg:pypi/yaml@5.3.1");

        Finding pypiFinding = new Finding(
                org, proj, scan, null, "CVE-2020-14343 PyYAML", null, FindingType.VULNERABILITY, Severity.CRITICAL,
                "CRITICAL", "TRIVY", "trivy", "0.77.0", "CVE-2020-14343", "yaml", "requirements.txt", null, null,
                "CVE-2020-14343", null, "yaml", "5.3.1", null, false, Instant.now(), Instant.now(),
                Environment.PRODUCTION, null, null, null, null, "fp-1");
        ReflectionTestUtils.setField(pypiFinding, "id", UUID.randomUUID());
        pypiFinding.setPurl("pkg:pypi/yaml@5.3.1");

        Finding ambiguousFinding = new Finding(
                org, proj, scan, null, "Ambiguous no-eco pkg", null, FindingType.VULNERABILITY, Severity.MEDIUM,
                "MEDIUM", "TRIVY", "trivy", "0.77.0", "CVE-2022-0000", "unknown-lib", null, null, null,
                "CVE-2022-0000", null, "unknown-lib", "1.0.0", null, false, Instant.now(), Instant.now(),
                Environment.PRODUCTION, null, null, null, null, "fp-2");
        ReflectionTestUtils.setField(ambiguousFinding, "id", UUID.randomUUID());

        VulnerabilityCorrelationService.CorrelationSummary summary = service.correlateAndPersist(
                org.getId(), proj.getId(), scan.getId(), List.of(npmPkg, pypiPkg), List.of(pypiFinding, ambiguousFinding));

        assertThat(summary.exactLinks()).hasSize(1);
        assertThat(summary.exactLinks().get(0).getSbomComponentId()).isEqualTo(pypiPkg.getId());
        assertThat(summary.exactLinks().get(0).getMatchMethod()).isEqualTo("PURL");
        assertThat(summary.unmatchedCount()).isEqualTo(1);
    }

    @Test
    void dependencyGraphHandlesCyclesAndIncompleteEdgesSafely() {
        SbomArtifactRepository artRepo = Mockito.mock(SbomArtifactRepository.class);
        SbomComponentRepository compRepo = Mockito.mock(SbomComponentRepository.class);
        SbomDependencyEdgeRepository edgeRepo = Mockito.mock(SbomDependencyEdgeRepository.class);
        DependencyGraphService service = new DependencyGraphService(artRepo, compRepo, edgeRepo);

        Organization org = new Organization("Test Org", "test-org-2");
        ReflectionTestUtils.setField(org, "id", UUID.randomUUID());
        User user = new User(org, "Dev", "dev2@example.test", "hash", Role.DEVELOPER);
        ReflectionTestUtils.setField(user, "id", UUID.randomUUID());
        Project proj = new Project(org, user, "cycle-app", null, Environment.PRODUCTION, RepoType.ZIP, "Node");
        ReflectionTestUtils.setField(proj, "id", UUID.randomUUID());
        Scan scan = new Scan(org, proj, null, user, Environment.PRODUCTION, "DEFAULT", "SBOM", "sha");
        ReflectionTestUtils.setField(scan, "id", UUID.randomUUID());

        SbomArtifact artifact = new SbomArtifact(
                org.getId(), proj.getId(), scan.getId(), "CycloneDX", "1.5", 3, "sha", "0.77.0", "bom.json", Instant.now());
        Mockito.when(artRepo.findFirstByProjectIdAndOrganizationIdOrderByGeneratedAtDesc(proj.getId(), org.getId()))
                .thenReturn(Optional.of(artifact));

        SbomComponent alpha = new SbomComponent(
                proj, scan, "alpha", "1.0.0", "npm", DependencyType.DIRECT, "MIT", 0, "Not affected", null);
        ReflectionTestUtils.setField(alpha, "id", UUID.randomUUID());
        alpha.setBomRef("alpha@1.0.0");

        SbomComponent beta = new SbomComponent(
                proj, scan, "beta", "2.0.0", "npm", DependencyType.TRANSITIVE, "MIT", 1, "Fix available", "alpha");
        ReflectionTestUtils.setField(beta, "id", UUID.randomUUID());
        beta.setBomRef("beta@2.0.0");

        SbomComponent gamma = new SbomComponent(
                proj, scan, "gamma", "0.9.0", "pypi", DependencyType.UNKNOWN, "Unknown", 0, "Not affected", null);
        ReflectionTestUtils.setField(gamma, "id", UUID.randomUUID());
        gamma.setBomRef("gamma@0.9.0");

        Mockito.when(compRepo.findAllByScanIdOrderByNameAsc(scan.getId())).thenReturn(List.of(alpha, beta, gamma));
        Mockito.when(edgeRepo.findAllByScanId(scan.getId())).thenReturn(List.of(
                new SbomDependencyEdgeEntity(org.getId(), proj.getId(), scan.getId(), DependencyGraphService.ROOT_VERTEX, "alpha@1.0.0", "ROOT_DEPENDS_ON"),
                new SbomDependencyEdgeEntity(org.getId(), proj.getId(), scan.getId(), "alpha@1.0.0", "beta@2.0.0", "DEPENDS_ON"),
                new SbomDependencyEdgeEntity(org.getId(), proj.getId(), scan.getId(), "beta@2.0.0", "alpha@1.0.0", "DEPENDS_ON")
        ));

        DependencyGraphDto graph = service.buildGraph(org.getId(), proj.getId(), "cycle-app", false, null, 100);
        assertThat(graph.hasCycles()).isTrue();
        assertThat(graph.incompleteGraph()).isTrue();
        assertThat(graph.nodes()).hasSize(4);
        DependencyGraphDto.DependencyNodeDto betaNode = graph.nodes().stream()
                .filter(n -> "beta".equals(n.name())).findFirst().orElseThrow();
        assertThat(betaNode.shortestPathFromRoot()).containsExactly("cycle-app", "alpha@1.0.0", "beta@2.0.0");
    }
}
