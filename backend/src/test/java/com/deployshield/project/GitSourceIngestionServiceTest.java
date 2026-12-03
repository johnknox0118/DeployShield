package com.deployshield.project;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.BaseEntity;
import com.deployshield.common.Environment;
import com.deployshield.config.GitIngestionProperties;
import com.deployshield.config.StorageProperties;
import com.deployshield.organization.Organization;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.SimpleTransactionStatus;

@ExtendWith(MockitoExtension.class)
class GitSourceIngestionServiceTest {

    @TempDir
    Path storageRoot;

    @Mock
    private ProjectRepository projectRepository;
    @Mock
    private ProjectSourceRepository projectSourceRepository;
    @Mock
    private SourceFileRepository sourceFileRepository;
    @Mock
    private UserRepository userRepository;
    @Mock
    private AuditService auditService;
    @Mock
    private PlatformTransactionManager transactionManager;

    @Test
    void cleansUpTempAndMarksFailedWhenCloneFailsOrTimesOut() throws Exception {
        lenient().when(transactionManager.getTransaction(any())).thenReturn(new SimpleTransactionStatus());
        SourceStorageService storage = new SourceStorageService(new StorageProperties(storageRoot.toString(), 50_000_000L, 4, 10));
        storage.initDirectories();

        GitIngestionProperties props = new GitIngestionProperties(
                true, List.of("github.com"), 10_000_000L, 100, 10, 1_000_000L, 5, 1
        );
        GitUrlAndSsrfValidator validator = new GitUrlAndSsrfValidator(props);
        GitSourceIngestionService service = new GitSourceIngestionService(
                projectRepository, projectSourceRepository, sourceFileRepository, userRepository,
                storage, new SourceInventoryService(), validator, props, auditService, transactionManager
        );

        Organization org = new Organization("Org", "org");
        setId(org, UUID.randomUUID());
        User user = new User(org, "Dev", "dev@example.com", "hash", Role.DEVELOPER);
        setId(user, UUID.randomUUID());
        DeployShieldPrincipal principal = new DeployShieldPrincipal(user);
        Project project = new Project(org, user, "svc", null, Environment.DEVELOPMENT, RepoType.GIT, "Java");
        UUID projectId = UUID.randomUUID();
        setId(project, projectId);
        UUID sourceId = UUID.randomUUID();

        when(projectRepository.findByIdAndOrganizationId(projectId, org.getId())).thenReturn(Optional.of(project));
        when(userRepository.findByIdAndOrganizationId(user.getId(), org.getId())).thenReturn(Optional.of(user));
        when(projectSourceRepository.saveAndFlush(any(ProjectSource.class))).thenAnswer(inv -> {
            ProjectSource ps = inv.getArgument(0);
            if (ps.getId() == null) {
                setId(ps, sourceId);
            }
            return ps;
        });
        when(projectSourceRepository.findById(sourceId)).thenAnswer(inv -> {
            ProjectSource ps = new ProjectSource(project, user, SourceType.GIT, "https://github.com/octocat/nope", null);
            setId(ps, sourceId);
            return Optional.of(ps);
        });

        // Non-existent repository on allowlisted host: either fails network or returns 404 from GitHub,
        // and must clean up temporary/source directories cleanly without leaking paths.
        assertThatThrownBy(() -> service.ingestRepository(
                principal,
                projectId,
                new ConnectRepositoryRequest("https://github.com/deployshield-nonexistent-org-99999/nonexistent-repo-99999"),
                "127.0.0.1"
        )).isInstanceOf(BadRequestException.class);

        assertThat(Files.exists(storageRoot.resolve("temporary").resolve(sourceId.toString()))).isFalse();
        assertThat(Files.exists(storage.resolveSourceDir(org.getId(), projectId, sourceId))).isFalse();
    }

    private static void setId(BaseEntity entity, UUID id) throws Exception {
        var f = BaseEntity.class.getDeclaredField("id");
        f.setAccessible(true);
        f.set(entity, id);
    }
}
