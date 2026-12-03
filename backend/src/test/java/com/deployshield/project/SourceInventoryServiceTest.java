package com.deployshield.project;

import static org.assertj.core.api.Assertions.assertThat;

import com.deployshield.common.Environment;
import com.deployshield.organization.Organization;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

class SourceInventoryServiceTest {

    private final SourceInventoryService inventoryService = new SourceInventoryService();

    @Test
    void classifiesSyntheticTestProjectFixturesAccurately() throws Exception {
        Path fixturesRoot = Path.of("..", "test-projects").toAbsolutePath().normalize();
        assertThat(Files.isDirectory(fixturesRoot)).isTrue();

        Organization org = new Organization("Test", "test");
        User user = new User(org, "Dev", "dev@example.com", "hash", Role.DEVELOPER);
        Project project = new Project(org, user, "fixture-proj", null, Environment.DEVELOPMENT, RepoType.ZIP, "Mixed");
        ProjectSource source = new ProjectSource(project, user, SourceType.ZIP, "mixed.zip", 1024L);

        ListAssertions.assertFixtureCategories(inventoryService, source, fixturesRoot.resolve("mixed-project"), Map.of(
                "Dockerfile", SourceFileCategory.CONTAINER,
                "compose.yaml", SourceFileCategory.CONTAINER,
                "package.json", SourceFileCategory.DEPENDENCY,
                "requirements.txt", SourceFileCategory.DEPENDENCY,
                ".github/workflows/ci.yml", SourceFileCategory.CI_CD,
                "infra/main.tf", SourceFileCategory.IAC,
                ".env.example", SourceFileCategory.ENV_CONFIG,
                "sbom.cdx.json", SourceFileCategory.SBOM
        ));

        ListAssertions.assertFixtureCategories(inventoryService, source, fixturesRoot.resolve("k8s-manifests"), Map.of(
                "k8s/deployment.yaml", SourceFileCategory.CONTAINER,
                "k8s/service.yaml", SourceFileCategory.CONTAINER
        ));

        ListAssertions.assertFixtureCategories(inventoryService, source, fixturesRoot.resolve("unsupported-only"), Map.of(
                "README.txt", SourceFileCategory.OTHER,
                "notes.md", SourceFileCategory.OTHER
        ));
    }

    private static final class ListAssertions {
        static void assertFixtureCategories(
                SourceInventoryService svc,
                ProjectSource source,
                Path dir,
                Map<String, SourceFileCategory> expected
        ) throws Exception {
            var files = svc.buildInventory(source, dir);
            Map<String, SourceFileCategory> actual = files.stream()
                    .collect(Collectors.toMap(SourceFile::getRelativePath, SourceFile::getCategory));
            assertThat(actual).containsAllEntriesOf(expected);
            assertThat(files).allSatisfy(f -> assertThat(f.getSha256Digest()).hasSize(64));
        }
    }
}
