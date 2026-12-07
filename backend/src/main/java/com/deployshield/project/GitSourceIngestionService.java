package com.deployshield.project;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.ApiException;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.config.GitIngestionProperties;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;
import org.eclipse.jgit.api.Git;
import org.eclipse.jgit.api.errors.GitAPIException;
import org.eclipse.jgit.lib.Constants;
import org.eclipse.jgit.lib.ObjectId;
import org.eclipse.jgit.lib.Ref;
import org.eclipse.jgit.lib.Repository;
import org.eclipse.jgit.revwalk.RevCommit;
import org.eclipse.jgit.revwalk.RevWalk;
import org.eclipse.jgit.transport.HttpTransport;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class GitSourceIngestionService {

    private static final Logger log = LoggerFactory.getLogger(GitSourceIngestionService.class);

    private final ProjectRepository projectRepository;
    private final ProjectSourceRepository projectSourceRepository;
    private final SourceFileRepository sourceFileRepository;
    private final UserRepository userRepository;
    private final SourceStorageService storageService;
    private final SourceInventoryService inventoryService;
    private final GitUrlAndSsrfValidator urlValidator;
    private final GitIngestionProperties gitProperties;
    private final AuditService auditService;
    private final TransactionTemplate transactionTemplate;

    public GitSourceIngestionService(
            ProjectRepository projectRepository,
            ProjectSourceRepository projectSourceRepository,
            SourceFileRepository sourceFileRepository,
            UserRepository userRepository,
            SourceStorageService storageService,
            SourceInventoryService inventoryService,
            GitUrlAndSsrfValidator urlValidator,
            GitIngestionProperties gitProperties,
            AuditService auditService,
            PlatformTransactionManager transactionManager
    ) {
        this.projectRepository = projectRepository;
        this.projectSourceRepository = projectSourceRepository;
        this.sourceFileRepository = sourceFileRepository;
        this.userRepository = userRepository;
        this.storageService = storageService;
        this.inventoryService = inventoryService;
        this.urlValidator = urlValidator;
        this.gitProperties = gitProperties;
        this.auditService = auditService;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
    }

    public ProjectSourceResponseDto ingestRepository(
            DeployShieldPrincipal principal,
            UUID projectId,
            ConnectRepositoryRequest req,
            String clientIp
    ) {
        if (!gitProperties.enabled()) {
            throw new BadRequestException("GIT_IMPORT_DISABLED", "Repository import is currently disabled.");
        }

        String normalizedUrl = urlValidator.validateAndNormalizeUrl(req.repositoryUrl());
        String host = java.net.URI.create(normalizedUrl).getHost();
        urlValidator.resolveAndValidatePublicAddresses(host);

        storageService.acquireImportSlot();
        Path tempDir = null;
        Path sourceDir = null;
        ProjectSource source = null;
        String projectName = "-";

        try {
            record Initialized(ProjectSource source, String projectName) {}
            Initialized init = transactionTemplate.execute(status -> {
                Project project = projectRepository.findByIdAndOrganizationId(projectId, principal.getOrganizationId())
                        .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
                User actor = userRepository.findByIdAndOrganizationId(principal.getUserId(), principal.getOrganizationId())
                        .orElseThrow(() -> new ResourceNotFoundException("Authenticated user not found."));
                ProjectSource ps = new ProjectSource(project, actor, SourceType.GIT, normalizedUrl, null);
                ps.setRepositoryUrl(normalizedUrl);
                ps.setLifecycleState(SourceLifecycleState.PROCESSING);
                ProjectSource saved = projectSourceRepository.saveAndFlush(ps);
                return new Initialized(saved, project.getName());
            });
            if (init == null) {
                throw new IllegalStateException("Failed to initialize repository source.");
            }
            source = init.source();
            projectName = init.projectName();
            UUID sourceId = source.getId();

            auditService.record(
                    principal.getOrganizationId(),
                    principal.getUserId(),
                    principal.getEmail(),
                    sourceId,
                    "SOURCE_IMPORT_STARTED",
                    "/api/v1/projects/" + projectId + "/repository",
                    projectName,
                    AuditResult.SUCCESS,
                    clientIp,
                    Map.of("repositoryUrl", normalizedUrl)
            );

            tempDir = storageService.allocateTempDir(sourceId);
            Path cloneDir = tempDir.resolve("repo");
            Files.createDirectories(cloneDir);

            String commitSha = shallowClonePublicRepository(normalizedUrl, cloneDir);

            sourceDir = storageService.allocateSourceDir(principal.getOrganizationId(), projectId, sourceId);
            Instant deadline = Instant.now().plusSeconds(gitProperties.timeoutSeconds());
            CopyStats copyStats = copyCleanWorktree(cloneDir, sourceDir, deadline);

            storageService.ensureStorageQuotaAvailable(copyStats.totalBytes());

            List<SourceFile> inventory = inventoryService.buildInventory(source, sourceDir);
            String manifestDigest = computeManifestSha256(commitSha, inventory);
            String storageKey = storageService.buildStorageKey(principal.getOrganizationId(), projectId, sourceId);

            ProjectSource completed = transactionTemplate.execute(status -> {
                ProjectSource managed = projectSourceRepository.findById(sourceId)
                        .orElseThrow(() -> new ResourceNotFoundException("Project source missing."));
                managed.setCommitSha(commitSha);
                managed.setSizeBytes(copyStats.totalBytes());
                managed.setExtractedSizeBytes(copyStats.totalBytes());
                managed.setFileCount(inventory.size());
                managed.setSha256Digest(manifestDigest);
                managed.setStorageKey(storageKey);
                managed.setStoragePath(storageKey);
                managed.setLifecycleState(SourceLifecycleState.READY);
                managed.setFailureReason(null);
                ProjectSource saved = projectSourceRepository.saveAndFlush(managed);
                sourceFileRepository.saveAll(inventory);
                return saved;
            });

            auditService.record(
                    principal.getOrganizationId(),
                    principal.getUserId(),
                    principal.getEmail(),
                    sourceId,
                    "SOURCE_IMPORT_COMPLETED",
                    "/api/v1/projects/" + projectId + "/repository",
                    projectName,
                    AuditResult.SUCCESS,
                    clientIp,
                    Map.of(
                            "repositoryUrl", normalizedUrl,
                            "commitSha", commitSha != null ? commitSha : "unknown",
                            "fileCount", inventory.size(),
                            "totalBytes", copyStats.totalBytes()
                    )
            );

            return new ProjectSourceResponseDto(
                    ProjectSourceDto.from(completed),
                    "Public HTTPS repository imported, validated, and inventoried."
            );
        } catch (ApiException ex) {
            handleFailure(principal, projectId, projectName, source, sourceDir, ex.getMessage(), clientIp);
            throw ex;
        } catch (GitAPIException | IOException ex) {
            String msg = "Public repository import failed or repository is unavailable.";
            handleFailure(principal, projectId, projectName, source, sourceDir, msg, clientIp);
            throw new BadRequestException("GIT_IMPORT_FAILED", msg);
        } catch (RuntimeException ex) {
            String msg = "Repository ingestion failed unexpectedly.";
            handleFailure(principal, projectId, projectName, source, sourceDir, msg, clientIp);
            throw ex;
        } finally {
            storageService.deleteDirectoryQuietly(tempDir);
            storageService.releaseImportSlot();
        }
    }

    public record VerifiedGitSourceResult(
            ProjectSource source,
            String checkedOutCommitSha,
            String manifestSha256,
            int fileCount
    ) {}

    /**
     * Phase 9 CI source verification: clones ONLY the trusted configured repository URL,
     * resolves exact commitSha, verifies reachability from expectedGitRef (if provided),
     * checks out exact commitSha, copies sanitized worktree (excluding .git and symlinks),
     * builds SHA-256 file inventory and persists a verified immutable ProjectSource.
     */
    public VerifiedGitSourceResult ingestVerifiedCommit(
            UUID organizationId,
            UUID projectId,
            User actor,
            String repositoryUrl,
            String expectedGitRef,
            String expectedCommitSha,
            boolean allowLocalFileRepo,
            String clientIp
    ) {
        if (!gitProperties.enabled()) {
            throw new BadRequestException("GIT_IMPORT_DISABLED", "Repository import is currently disabled.");
        }
        String cleanCommit = normalizeCommitSha(expectedCommitSha);
        final String normalizedUrl;
        boolean localFileMode = allowLocalFileRepo && repositoryUrl != null && repositoryUrl.trim().startsWith("file://");
        if (localFileMode) {
            String trimmed = repositoryUrl.trim();
            if (trimmed.contains("..")) {
                throw new BadRequestException("INVALID_REPOSITORY_URL", "Path traversal in local test repo URL is forbidden.");
            }
            normalizedUrl = trimmed;
        } else {
            normalizedUrl = urlValidator.validateAndNormalizeUrl(repositoryUrl);
            String host = java.net.URI.create(normalizedUrl).getHost();
            urlValidator.resolveAndValidatePublicAddresses(host);
        }

        DeployShieldPrincipal actorPrincipal = new DeployShieldPrincipal(actor);
        storageService.acquireImportSlot();
        Path tempDir = null;
        Path sourceDir = null;
        ProjectSource source = null;
        String projectName = "-";

        try {
            record Initialized(ProjectSource source, String projectName) {}
            Initialized init = transactionTemplate.execute(status -> {
                Project project = projectRepository.findByIdAndOrganizationId(projectId, organizationId)
                        .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
                ProjectSource ps = new ProjectSource(
                        project,
                        actor,
                        SourceType.GIT,
                        normalizedUrl + "@" + cleanCommit.substring(0, 12),
                        null
                );
                ps.setRepositoryUrl(normalizedUrl);
                ps.setCommitSha(cleanCommit);
                ps.setLifecycleState(SourceLifecycleState.PROCESSING);
                ProjectSource saved = projectSourceRepository.saveAndFlush(ps);
                return new Initialized(saved, project.getName());
            });
            if (init == null) {
                throw new IllegalStateException("Failed to initialize CI verified source.");
            }
            source = init.source();
            projectName = init.projectName();
            UUID sourceId = source.getId();

            tempDir = storageService.allocateTempDir(sourceId);
            Path cloneDir = tempDir.resolve("repo");
            Files.createDirectories(cloneDir);

            String verifiedCommit = cloneAndVerifyCommit(normalizedUrl, expectedGitRef, cleanCommit, cloneDir, localFileMode);

            sourceDir = storageService.allocateSourceDir(organizationId, projectId, sourceId);
            Instant deadline = Instant.now().plusSeconds(gitProperties.timeoutSeconds());
            CopyStats copyStats = copyCleanWorktree(cloneDir, sourceDir, deadline);

            storageService.ensureStorageQuotaAvailable(copyStats.totalBytes());

            List<SourceFile> inventory = inventoryService.buildInventory(source, sourceDir);
            String manifestDigest = computeManifestSha256(verifiedCommit, inventory);
            String storageKey = storageService.buildStorageKey(organizationId, projectId, sourceId);

            ProjectSource completed = transactionTemplate.execute(status -> {
                ProjectSource managed = projectSourceRepository.findById(sourceId)
                        .orElseThrow(() -> new ResourceNotFoundException("Project source missing."));
                managed.setCommitSha(verifiedCommit);
                managed.setSizeBytes(copyStats.totalBytes());
                managed.setExtractedSizeBytes(copyStats.totalBytes());
                managed.setFileCount(inventory.size());
                managed.setSha256Digest(manifestDigest);
                managed.setStorageKey(storageKey);
                managed.setStoragePath(storageKey);
                managed.setLifecycleState(SourceLifecycleState.READY);
                managed.setFailureReason(null);
                ProjectSource saved = projectSourceRepository.saveAndFlush(managed);
                sourceFileRepository.saveAll(inventory);
                return saved;
            });

            auditService.record(
                    organizationId, actor.getId(), actor.getEmail(), sourceId,
                    "CI_SOURCE_COMMIT_VERIFIED",
                    "/api/v1/ci/pipelines/trigger",
                    projectName,
                    AuditResult.SUCCESS,
                    clientIp,
                    Map.of("commitSha", verifiedCommit, "gitRef", expectedGitRef != null ? expectedGitRef : "-",
                            "fileCount", inventory.size(), "manifestSha256", manifestDigest)
            );
            return new VerifiedGitSourceResult(completed, verifiedCommit, manifestDigest, inventory.size());
        } catch (ApiException ex) {
            handleFailure(actorPrincipal, projectId, projectName, source, sourceDir, ex.getMessage(), clientIp);
            throw ex;
        } catch (GitAPIException | IOException ex) {
            log.warn("CI verified commit checkout failed for project {}: {} - {}",
                    projectId, ex.getClass().getSimpleName(), ex.getMessage());
            String msg = "Verified CI commit checkout failed or commit is unreachable.";
            handleFailure(actorPrincipal, projectId, projectName, source, sourceDir, msg, clientIp);
            throw new BadRequestException("CI_SOURCE_VERIFICATION_FAILED", msg);
        } catch (RuntimeException ex) {
            String msg = "Verified CI source ingestion failed unexpectedly.";
            handleFailure(actorPrincipal, projectId, projectName, source, sourceDir, msg, clientIp);
            throw ex;
        } finally {
            storageService.deleteDirectoryQuietly(tempDir);
            storageService.releaseImportSlot();
        }
    }

    private String cloneAndVerifyCommit(
            String normalizedUrl,
            String expectedGitRef,
            String cleanCommit,
            Path cloneDir,
            boolean localFileMode
    ) throws GitAPIException, IOException {
        SsrfGuardedHttpConnectionFactory connectionFactory =
                new SsrfGuardedHttpConnectionFactory(urlValidator, gitProperties.maxRedirects());

        var cloneCmd = Git.cloneRepository()
                .setURI(normalizedUrl)
                .setDirectory(cloneDir.toFile())
                .setCloneAllBranches(true)
                .setCloneSubmodules(false)
                .setNoCheckout(false)
                .setTimeout(gitProperties.timeoutSeconds())
                .setCredentialsProvider(null);
        if (!localFileMode) {
            cloneCmd.setTransportConfigCallback(transport -> {
                if (transport instanceof HttpTransport httpTransport) {
                    httpTransport.setConnectionFactory(connectionFactory);
                }
            });
        }

        try (Git git = cloneCmd.call()) {
            Repository repo = git.getRepository();
            ObjectId commitObjId = repo.resolve(cleanCommit);
            if (commitObjId == null) {
                throw new BadRequestException("COMMIT_NOT_FOUND",
                        "Claimed commit SHA " + cleanCommit + " does not exist in configured repository.");
            }
            try (RevWalk revWalk = new RevWalk(repo)) {
                RevCommit targetCommit = revWalk.parseCommit(commitObjId);
                if (expectedGitRef != null && !expectedGitRef.isBlank()) {
                    Ref ref = resolveExpectedRef(repo, expectedGitRef.trim());
                    if (ref == null || ref.getObjectId() == null) {
                        throw new BadRequestException("GIT_REF_NOT_FOUND",
                                "Claimed Git ref '" + expectedGitRef + "' was not found in repository.");
                    }
                    RevCommit refTip = revWalk.parseCommit(ref.getObjectId());
                    if (!revWalk.isMergedInto(targetCommit, refTip)) {
                        throw new BadRequestException("REF_COMMIT_MISMATCH",
                                "Claimed commit SHA " + cleanCommit + " is not reachable from Git ref " + expectedGitRef + ".");
                    }
                }
            }

            git.checkout().setName(cleanCommit).setForced(true).call();
            ObjectId checkedOutHead = repo.resolve(Constants.HEAD);
            if (checkedOutHead == null || !cleanCommit.equalsIgnoreCase(checkedOutHead.getName())) {
                throw new BadRequestException("CHECKOUT_COMMIT_MISMATCH",
                        "Checked out HEAD does not match requested commit SHA.");
            }
            return checkedOutHead.getName();
        }
    }

    private static Ref resolveExpectedRef(Repository repo, String rawRef) throws IOException {
        Ref direct = repo.findRef(rawRef);
        if (direct != null) {
            return direct;
        }
        String branch = rawRef.startsWith("refs/heads/") ? rawRef.substring("refs/heads/".length()) : rawRef;
        Ref remoteBranch = repo.findRef("refs/remotes/origin/" + branch);
        if (remoteBranch != null) {
            return remoteBranch;
        }
        if (!rawRef.startsWith("refs/")) {
            Ref local = repo.findRef("refs/heads/" + rawRef);
            if (local != null) return local;
            return repo.findRef("refs/tags/" + rawRef);
        }
        return null;
    }

    private static String normalizeCommitSha(String rawSha) {
        if (rawSha == null || rawSha.isBlank()) {
            throw new BadRequestException("INVALID_COMMIT_SHA", "A full 40-hex Git commit SHA is required.");
        }
        String trimmed = rawSha.trim().toLowerCase(java.util.Locale.ROOT);
        if (!trimmed.matches("^[0-9a-f]{40}$")) {
            throw new BadRequestException("INVALID_COMMIT_SHA",
                    "Commit SHA must be an exact 40-character hexadecimal SHA-1 hash.");
        }
        return trimmed;
    }

    private String shallowClonePublicRepository(String normalizedUrl, Path cloneDir) throws GitAPIException, IOException {
        SsrfGuardedHttpConnectionFactory connectionFactory =
                new SsrfGuardedHttpConnectionFactory(urlValidator, gitProperties.maxRedirects());

        try (Git git = Git.cloneRepository()
                .setURI(normalizedUrl)
                .setDirectory(cloneDir.toFile())
                .setDepth(1)
                .setCloneAllBranches(false)
                .setCloneSubmodules(false)
                .setNoCheckout(false)
                .setTimeout(gitProperties.timeoutSeconds())
                .setCredentialsProvider(null)
                .setTransportConfigCallback(transport -> {
                    if (transport instanceof HttpTransport httpTransport) {
                        httpTransport.setConnectionFactory(connectionFactory);
                    }
                })
                .call()) {
            ObjectId head = git.getRepository().resolve(Constants.HEAD);
            return head != null ? head.getName() : null;
        }
    }

    private CopyStats copyCleanWorktree(Path cloneDir, Path targetDir, Instant deadline) throws IOException {
        Path normalizedClone = cloneDir.toAbsolutePath().normalize();
        long totalBytes = 0L;
        int fileCount = 0;

        try (Stream<Path> walk = Files.walk(normalizedClone)) {
            List<Path> entries = walk.toList();
            for (Path entry : entries) {
                if (Instant.now().isAfter(deadline)) {
                    throw new BadRequestException("INGESTION_TIMEOUT", "Repository import exceeded configured timeout.");
                }
                if (entry.equals(normalizedClone)) {
                    continue;
                }
                Path rel = normalizedClone.relativize(entry);
                String relUnix = rel.toString().replace('\\', '/');
                if (relUnix.equals(".git") || relUnix.startsWith(".git/")) {
                    continue;
                }
                if (Files.isSymbolicLink(entry)) {
                    throw new BadRequestException("SYMLINK_NOT_ALLOWED", "Repository contains unsupported symbolic links.");
                }
                int depth = rel.getNameCount();
                if (depth > gitProperties.maxDepth()) {
                    throw new BadRequestException(
                            "REPOSITORY_DEPTH_EXCEEDED",
                            "Repository directory depth exceeds configured limit (" + gitProperties.maxDepth() + ")."
                    );
                }

                Path dest = storageService.resolveSafeTarget(targetDir, relUnix);
                if (Files.isDirectory(entry, LinkOption.NOFOLLOW_LINKS)) {
                    Files.createDirectories(dest);
                } else if (Files.isRegularFile(entry, LinkOption.NOFOLLOW_LINKS)) {
                    fileCount++;
                    if (fileCount > gitProperties.maxFileCount()) {
                        throw new BadRequestException(
                                "TOO_MANY_REPOSITORY_FILES",
                                "Repository exceeds maximum allowed file count (" + gitProperties.maxFileCount() + ")."
                        );
                    }
                    long size = Files.size(entry);
                    if (size > gitProperties.maxSingleFileBytes()) {
                        throw new BadRequestException(
                                "REPOSITORY_FILE_TOO_LARGE",
                                "Repository contains a file exceeding the individual file size limit."
                        );
                    }
                    totalBytes += size;
                    if (totalBytes > gitProperties.maxExtractedBytes()) {
                        throw new BadRequestException(
                                "REPOSITORY_SIZE_EXCEEDED",
                                "Repository size exceeds the maximum import size limit."
                        );
                    }
                    if (dest.getParent() != null) {
                        Files.createDirectories(dest.getParent());
                    }
                    Files.copy(entry, dest);
                }
            }
        }

        if (fileCount == 0) {
            throw new BadRequestException("EMPTY_REPOSITORY", "Imported repository does not contain any files.");
        }
        return new CopyStats(totalBytes, fileCount);
    }

    private void handleFailure(
            DeployShieldPrincipal principal,
            UUID projectId,
            String projectName,
            ProjectSource source,
            Path sourceDir,
            String sanitizedReason,
            String clientIp
    ) {
        storageService.deleteDirectoryQuietly(sourceDir);
        if (source != null) {
            UUID sourceId = source.getId();
            String truncatedReason = sanitizedReason != null && sanitizedReason.length() > 300
                    ? sanitizedReason.substring(0, 300)
                    : sanitizedReason;
            transactionTemplate.executeWithoutResult(status ->
                    projectSourceRepository.findById(sourceId).ifPresent(ps -> {
                        ps.setLifecycleState(SourceLifecycleState.FAILED);
                        ps.setFailureReason(truncatedReason);
                        projectSourceRepository.save(ps);
                    })
            );
            auditService.record(
                    principal.getOrganizationId(),
                    principal.getUserId(),
                    principal.getEmail(),
                    sourceId,
                    "SOURCE_IMPORT_FAILED",
                    "/api/v1/projects/" + projectId + "/repository",
                    projectName,
                    AuditResult.DENIED,
                    clientIp,
                    Map.of("reason", truncatedReason != null ? truncatedReason : "Import failed")
            );
        }
    }

    private static String computeManifestSha256(String commitSha, List<SourceFile> files) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            if (commitSha != null) {
                md.update(commitSha.getBytes(StandardCharsets.UTF_8));
            }
            for (SourceFile sf : files) {
                md.update((sf.getRelativePath() + ":" + sf.getSha256Digest() + "\n").getBytes(StandardCharsets.UTF_8));
            }
            return HexFormat.of().formatHex(md.digest());
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    private record CopyStats(long totalBytes, int fileCount) {
    }
}
