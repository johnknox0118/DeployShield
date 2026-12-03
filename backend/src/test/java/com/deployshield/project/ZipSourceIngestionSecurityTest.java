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
import com.deployshield.config.StorageProperties;
import com.deployshield.config.ZipIngestionProperties;
import com.deployshield.organization.Organization;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry;
import org.apache.commons.compress.archivers.zip.ZipArchiveOutputStream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.SimpleTransactionStatus;

@ExtendWith(MockitoExtension.class)
class ZipSourceIngestionSecurityTest {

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

    private SourceStorageService storageService;
    private ZipSourceIngestionService zipService;
    private DeployShieldPrincipal principal;
    private UUID projectId;
    private UUID sourceId;

    @BeforeEach
    void setUp() throws Exception {
        lenient().when(transactionManager.getTransaction(any())).thenReturn(new SimpleTransactionStatus());

        storageService = new SourceStorageService(new StorageProperties(storageRoot.toString(), 50_000_000L, 4, 10));
        storageService.initDirectories();

        ZipIngestionProperties zipProps = new ZipIngestionProperties(
                100_000L,   // maxCompressedBytes (100 KB for bounded tests)
                50_000L,    // maxExtractedBytes (50 KB)
                5,          // maxFileCount
                4,          // maxDepth
                20_000L,    // maxSingleFileBytes
                50,         // maxCompressionRatio
                30          // timeoutSeconds
        );

        zipService = new ZipSourceIngestionService(
                projectRepository,
                projectSourceRepository,
                sourceFileRepository,
                userRepository,
                storageService,
                new SourceInventoryService(),
                zipProps,
                auditService,
                transactionManager
        );

        Organization org = new Organization("Org", "org");
        setId(org, UUID.randomUUID());
        User user = new User(org, "Dev", "dev@example.com", "hash", Role.DEVELOPER);
        setId(user, UUID.randomUUID());
        principal = new DeployShieldPrincipal(user);

        Project project = new Project(org, user, "svc", null, Environment.DEVELOPMENT, RepoType.ZIP, "Java");
        projectId = UUID.randomUUID();
        setId(project, projectId);
        sourceId = UUID.randomUUID();

        lenient().when(projectRepository.findByIdAndOrganizationId(projectId, org.getId())).thenReturn(Optional.of(project));
        lenient().when(userRepository.findByIdAndOrganizationId(user.getId(), org.getId())).thenReturn(Optional.of(user));
        lenient().when(projectSourceRepository.saveAndFlush(any(ProjectSource.class))).thenAnswer(inv -> {
            ProjectSource ps = inv.getArgument(0);
            if (ps.getId() == null) {
                setId(ps, sourceId);
            }
            return ps;
        });
        lenient().when(projectSourceRepository.findById(sourceId)).thenAnswer(inv -> {
            ProjectSource ps = new ProjectSource(project, user, SourceType.ZIP, "test.zip", 10L);
            setId(ps, sourceId);
            return Optional.of(ps);
        });
        lenient().when(sourceFileRepository.saveAll(any())).thenAnswer(inv -> inv.getArgument(0));
    }

    @Test
    void ingestsValidZipAndInventoriesFiles() {
        byte[] zip = buildZip(zos -> {
            addFile(zos, "Dockerfile", "FROM alpine:3.20\n");
            addFile(zos, "src/package.json", "{\"name\":\"demo\"}\n");
        });
        var res = zipService.ingestZip(principal, projectId,
                new MockMultipartFile("file", "valid.zip", "application/zip", zip), "127.0.0.1");

        assertThat(res.source().status()).isEqualTo(SourceStatus.READY);
        assertThat(res.source().fileCount()).isEqualTo(2);
        assertThat(res.source().sha256Digest()).hasSize(64);
        assertThat(Files.exists(storageRoot.resolve("temporary").resolve(sourceId.toString()))).isFalse();
        assertThat(Files.exists(storageService.resolveSourceDir(principal.getOrganizationId(), projectId, sourceId).resolve("Dockerfile"))).isTrue();
    }

    @Test
    void rejectsEmptyAndCorruptedAndOversizedArchives() {
        byte[] emptyZip = buildZip(zos -> {});
        assertRejected(emptyZip, "EMPTY_ARCHIVE");

        byte[] corrupt = "PK\u0003\u0004corrupted-archive-data".getBytes(StandardCharsets.UTF_8);
        assertThatThrownBy(() -> zipService.ingestZip(principal, projectId,
                new MockMultipartFile("file", "corrupt.zip", "application/zip", corrupt), "127.0.0.1"))
                .isInstanceOf(BadRequestException.class);

        byte[] huge = new byte[105_000];
        huge[0] = 'P';
        huge[1] = 'K';
        assertThatThrownBy(() -> zipService.ingestZip(principal, projectId,
                new MockMultipartFile("file", "big.zip", "application/zip", huge), "127.0.0.1"))
                .isInstanceOf(ZipSourceIngestionService.PayloadTooLargeException.class);
    }

    @Test
    void rejectsZipSlipAbsoluteDriveUncAndWindowsTraversal() {
        assertRejected(buildZip(zos -> addFile(zos, "../../evil.txt", "x")), "INVALID_ARCHIVE_PATH");
        assertRejected(buildZip(zos -> addFile(zos, "/etc/passwd", "x")), "INVALID_ARCHIVE_PATH");
        assertRejected(buildZip(zos -> addFile(zos, "C:\\Windows\\evil.txt", "x")), "INVALID_ARCHIVE_PATH");
        assertRejected(buildZip(zos -> addFile(zos, "\\\\server\\share\\evil.txt", "x")), "INVALID_ARCHIVE_PATH");
        assertRejected(buildZip(zos -> addFile(zos, "a\\..\\..\\evil.txt", "x")), "INVALID_ARCHIVE_PATH");
        assertRejected(buildZip(zos -> addFile(zos, "CON.txt", "x")), "INVALID_ARCHIVE_PATH");
    }

    @Test
    void rejectsSymlinkEntriesDuplicateCaseCollisionsAndNestedArchives() throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipArchiveOutputStream zos = new ZipArchiveOutputStream(baos)) {
            ZipArchiveEntry sym = new ZipArchiveEntry("link.txt");
            sym.setUnixMode(0120777);
            zos.putArchiveEntry(sym);
            zos.write("/etc/passwd".getBytes(StandardCharsets.UTF_8));
            zos.closeArchiveEntry();
        }
        assertRejected(baos.toByteArray(), "SYMLINK_NOT_ALLOWED");

        byte[] caseCollision = buildZip(zos -> {
            addFile(zos, "src/App.txt", "a");
            addFile(zos, "src/app.txt", "b");
        });
        assertRejected(caseCollision, "DUPLICATE_ARCHIVE_PATH");

        byte[] nested = buildZip(zos -> addFile(zos, "nested/inner.zip", "PK\u0003\u0004"));
        assertRejected(nested, "NESTED_ARCHIVE_NOT_ALLOWED");
    }

    @Test
    void enforcesFileCountExtractedSizeDepthLimitsAndCleansUpOnFailure() {
        byte[] tooMany = buildZip(zos -> {
            for (int i = 0; i < 6; i++) {
                addFile(zos, "f" + i + ".txt", "ok");
            }
        });
        assertRejected(tooMany, "TOO_MANY_ARCHIVE_FILES");

        byte[] tooDeep = buildZip(zos -> addFile(zos, "a/b/c/d/e.txt", "deep"));
        assertRejected(tooDeep, "ARCHIVE_DEPTH_EXCEEDED");

        byte[] tooBigSingle = buildZip(zos -> addFile(zos, "large.txt", "A".repeat(25_000)));
        assertRejected(tooBigSingle, "ARCHIVE_FILE_TOO_LARGE");

        // Ensure failed source directory was cleaned up completely
        assertThat(Files.exists(storageService.resolveSourceDir(principal.getOrganizationId(), projectId, sourceId))).isFalse();
        assertThat(Files.exists(storageRoot.resolve("temporary").resolve(sourceId.toString()))).isFalse();
    }

    private void assertRejected(byte[] zipBytes, String expectedCode) {
        assertThatThrownBy(() -> zipService.ingestZip(
                principal,
                projectId,
                new MockMultipartFile("file", "bad.zip", "application/zip", zipBytes),
                "127.0.0.1"
        ))
                .isInstanceOf(BadRequestException.class)
                .extracting("code")
                .isEqualTo(expectedCode);
    }

    private static byte[] buildZip(ZipWriter writer) {
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            try (ZipOutputStream zos = new ZipOutputStream(baos)) {
                writer.write(zos);
            }
            return baos.toByteArray();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    private static void addFile(ZipOutputStream zos, String name, String content) throws Exception {
        zos.putNextEntry(new ZipEntry(name));
        zos.write(content.getBytes(StandardCharsets.UTF_8));
        zos.closeEntry();
    }

    @FunctionalInterface
    private interface ZipWriter {
        void write(ZipOutputStream zos) throws Exception;
    }

    private static void setId(BaseEntity entity, UUID id) throws Exception {
        var f = BaseEntity.class.getDeclaredField("id");
        f.setAccessible(true);
        f.set(entity, id);
    }
}
