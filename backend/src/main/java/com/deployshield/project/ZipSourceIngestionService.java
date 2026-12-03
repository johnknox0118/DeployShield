package com.deployshield.project;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.ApiException;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.config.ZipIngestionProperties;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry;
import org.apache.commons.compress.archivers.zip.ZipFile;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.multipart.MultipartFile;

@Service
public class ZipSourceIngestionService {

    private static final Pattern DRIVE_LETTER_PATTERN = Pattern.compile("^[A-Za-z]:.*");
    private static final Set<String> WINDOWS_RESERVED_NAMES = Set.of(
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    );
    private static final Set<String> NESTED_ARCHIVE_EXTENSIONS = Set.of(
            "zip", "tar", "tgz", "gz", "bz2", "xz", "7z", "rar"
    );
    private static final int UNIX_FILE_TYPE_MASK = 0170000;
    private static final int UNIX_REGULAR_FILE = 0100000;
    private static final int UNIX_DIRECTORY = 0040000;

    private final ProjectRepository projectRepository;
    private final ProjectSourceRepository projectSourceRepository;
    private final SourceFileRepository sourceFileRepository;
    private final UserRepository userRepository;
    private final SourceStorageService storageService;
    private final SourceInventoryService inventoryService;
    private final ZipIngestionProperties zipProperties;
    private final AuditService auditService;
    private final TransactionTemplate transactionTemplate;

    public ZipSourceIngestionService(
            ProjectRepository projectRepository,
            ProjectSourceRepository projectSourceRepository,
            SourceFileRepository sourceFileRepository,
            UserRepository userRepository,
            SourceStorageService storageService,
            SourceInventoryService inventoryService,
            ZipIngestionProperties zipProperties,
            AuditService auditService,
            PlatformTransactionManager transactionManager
    ) {
        this.projectRepository = projectRepository;
        this.projectSourceRepository = projectSourceRepository;
        this.sourceFileRepository = sourceFileRepository;
        this.userRepository = userRepository;
        this.storageService = storageService;
        this.inventoryService = inventoryService;
        this.zipProperties = zipProperties;
        this.auditService = auditService;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
    }

    public ProjectSourceResponseDto ingestZip(
            DeployShieldPrincipal principal,
            UUID projectId,
            MultipartFile file,
            String clientIp
    ) {
        if (file == null || file.isEmpty()) {
            throw new BadRequestException("EMPTY_UPLOAD", "Choose a non-empty .zip file to upload.");
        }

        String sanitizedFilename = sanitizeOriginalFilename(file.getOriginalFilename());
        if (!sanitizedFilename.toLowerCase(Locale.ROOT).endsWith(".zip")) {
            throw new BadRequestException("INVALID_FILE_TYPE", "Only .zip archives are supported.");
        }

        if (file.getSize() > zipProperties.maxCompressedBytes()) {
            throw new PayloadTooLargeException(
                    "ARCHIVE_TOO_LARGE",
                    "Uploaded ZIP archive exceeds the maximum size limit."
            );
        }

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
                ProjectSource ps = new ProjectSource(project, actor, SourceType.ZIP, sanitizedFilename, file.getSize());
                ps.setOriginalFilename(sanitizedFilename);
                ps.setLifecycleState(SourceLifecycleState.PROCESSING);
                ProjectSource saved = projectSourceRepository.saveAndFlush(ps);
                return new Initialized(saved, project.getName());
            });
            if (init == null) {
                throw new IllegalStateException("Failed to initialize source record.");
            }
            source = init.source();
            projectName = init.projectName();
            UUID sourceId = source.getId();

            auditService.record(
                    principal.getOrganizationId(),
                    principal.getUserId(),
                    principal.getEmail(),
                    sourceId,
                    "SOURCE_UPLOAD_STARTED",
                    "/api/v1/projects/" + projectId + "/uploads",
                    projectName,
                    AuditResult.SUCCESS,
                    clientIp,
                    Map.of("filename", sanitizedFilename, "declaredSize", file.getSize())
            );

            tempDir = storageService.allocateTempDir(sourceId);
            Path tempArchive = tempDir.resolve("upload.zip");

            ArchiveWriteResult writeResult = writeAndHashArchive(file, tempArchive);
            sourceDir = storageService.allocateSourceDir(principal.getOrganizationId(), projectId, sourceId);

            Instant deadline = Instant.now().plusSeconds(zipProperties.timeoutSeconds());
            ExtractionResult extracted = extractSafely(tempArchive, writeResult.compressedBytes(), sourceDir, deadline);

            storageService.ensureStorageQuotaAvailable(extracted.extractedBytes());

            ProjectSource finalSourceRef = source;
            List<SourceFile> inventory = inventoryService.buildInventory(finalSourceRef, sourceDir);
            String storageKey = storageService.buildStorageKey(principal.getOrganizationId(), projectId, sourceId);

            ProjectSource completed = transactionTemplate.execute(status -> {
                ProjectSource managed = projectSourceRepository.findById(sourceId)
                        .orElseThrow(() -> new ResourceNotFoundException("Project source missing."));
                managed.setSizeBytes(writeResult.compressedBytes());
                managed.setSha256Digest(writeResult.sha256());
                managed.setExtractedSizeBytes(extracted.extractedBytes());
                managed.setFileCount(inventory.size());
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
                    "SOURCE_UPLOAD_COMPLETED",
                    "/api/v1/projects/" + projectId + "/uploads",
                    projectName,
                    AuditResult.SUCCESS,
                    clientIp,
                    Map.of(
                            "filename", sanitizedFilename,
                            "sizeBytes", writeResult.compressedBytes(),
                            "extractedBytes", extracted.extractedBytes(),
                            "fileCount", inventory.size()
                    )
            );

            return new ProjectSourceResponseDto(
                    ProjectSourceDto.from(completed),
                    "ZIP archive validated, extracted, and inventoried."
            );
        } catch (ApiException ex) {
            handleFailure(principal, projectId, projectName, source, sourceDir, ex.getMessage(), clientIp);
            throw ex;
        } catch (IOException ex) {
            String msg = "Uploaded ZIP archive could not be processed or is corrupted.";
            handleFailure(principal, projectId, projectName, source, sourceDir, msg, clientIp);
            throw new BadRequestException("CORRUPT_ARCHIVE", msg);
        } catch (RuntimeException ex) {
            String msg = "ZIP ingestion failed unexpectedly.";
            handleFailure(principal, projectId, projectName, source, sourceDir, msg, clientIp);
            throw ex;
        } finally {
            storageService.deleteDirectoryQuietly(tempDir);
            storageService.releaseImportSlot();
        }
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
                    "SOURCE_UPLOAD_FAILED",
                    "/api/v1/projects/" + projectId + "/uploads",
                    projectName,
                    AuditResult.DENIED,
                    clientIp,
                    Map.of("reason", truncatedReason != null ? truncatedReason : "Upload failed")
            );
        }
    }

    private ArchiveWriteResult writeAndHashArchive(MultipartFile file, Path tempArchive) throws IOException {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }

        long totalBytes = 0L;
        byte[] firstFour = new byte[4];
        int headerRead = 0;

        try (InputStream in = file.getInputStream();
             OutputStream out = Files.newOutputStream(tempArchive)) {
            byte[] buf = new byte[8192];
            int read;
            while ((read = in.read(buf)) != -1) {
                if (headerRead < 4) {
                    int copyLen = Math.min(4 - headerRead, read);
                    System.arraycopy(buf, 0, firstFour, headerRead, copyLen);
                    headerRead += copyLen;
                }
                totalBytes += read;
                if (totalBytes > zipProperties.maxCompressedBytes()) {
                    throw new PayloadTooLargeException(
                            "ARCHIVE_TOO_LARGE",
                            "Uploaded ZIP archive exceeds the maximum compressed size limit."
                    );
                }
                digest.update(buf, 0, read);
                out.write(buf, 0, read);
            }
        }

        if (totalBytes < 4 || firstFour[0] != 'P' || firstFour[1] != 'K') {
            throw new BadRequestException("INVALID_ZIP_ARCHIVE", "Uploaded file is not a valid ZIP archive.");
        }

        return new ArchiveWriteResult(totalBytes, HexFormat.of().formatHex(digest.digest()));
    }

    private ExtractionResult extractSafely(
            Path tempArchive,
            long compressedSize,
            Path extractRoot,
            Instant deadline
    ) throws IOException {
        long totalExtractedBytes = 0L;
        int fileCount = 0;
        Set<String> seenCaseInsensitivePaths = new HashSet<>();

        try (ZipFile zipFile = ZipFile.builder().setPath(tempArchive).get()) {
            Enumeration<ZipArchiveEntry> entries = zipFile.getEntries();
            while (entries.hasMoreElements()) {
                checkTimeout(deadline);
                ZipArchiveEntry entry = entries.nextElement();

                if (entry.getGeneralPurposeBit() != null && entry.getGeneralPurposeBit().usesEncryption()) {
                    throw new BadRequestException(
                            "ENCRYPTED_ARCHIVE_UNSUPPORTED",
                            "Password-protected or encrypted ZIP entries are not supported."
                    );
                }
                if (entry.isUnixSymlink()) {
                    throw new BadRequestException(
                            "SYMLINK_NOT_ALLOWED",
                            "Symbolic links inside ZIP archives are not permitted."
                    );
                }
                int unixType = entry.getUnixMode() & UNIX_FILE_TYPE_MASK;
                if (unixType != 0 && unixType != UNIX_REGULAR_FILE && unixType != UNIX_DIRECTORY) {
                    throw new BadRequestException(
                            "UNSAFE_ARCHIVE_ENTRY",
                            "Unsupported special file entry detected in ZIP archive."
                    );
                }

                String normalizedPath = validateAndNormalizeEntryPath(entry.getName(), entry.isDirectory());

                if (entry.isDirectory()) {
                    if (!normalizedPath.isEmpty()) {
                        Path dirPath = storageService.resolveSafeTarget(extractRoot, normalizedPath);
                        Files.createDirectories(dirPath);
                    }
                    continue;
                }

                if (normalizedPath.isEmpty()) {
                    throw new BadRequestException("INVALID_ARCHIVE_PATH", "Archive contains an empty file path.");
                }

                String lowerKey = normalizedPath.toLowerCase(Locale.ROOT);
                if (!seenCaseInsensitivePaths.add(lowerKey)) {
                    throw new BadRequestException(
                            "DUPLICATE_ARCHIVE_PATH",
                            "Duplicate or case-colliding path detected in archive: " + normalizedPath
                    );
                }

                String ext = SourceInventoryService.extractExtension(Path.of(normalizedPath).getFileName().toString());
                if (ext != null && NESTED_ARCHIVE_EXTENSIONS.contains(ext)) {
                    throw new BadRequestException(
                            "NESTED_ARCHIVE_NOT_ALLOWED",
                            "Nested archive files are not permitted in Phase 2 uploads."
                    );
                }

                fileCount++;
                if (fileCount > zipProperties.maxFileCount()) {
                    throw new BadRequestException(
                            "TOO_MANY_ARCHIVE_FILES",
                            "Archive exceeds maximum allowed file count (" + zipProperties.maxFileCount() + ")."
                    );
                }

                Path target = storageService.resolveSafeTarget(extractRoot, normalizedPath);
                if (target.getParent() != null) {
                    Files.createDirectories(target.getParent());
                }

                long entryBytes = 0L;
                byte[] buf = new byte[8192];
                try (InputStream entryIn = zipFile.getInputStream(entry);
                     OutputStream out = Files.newOutputStream(target)) {
                    int read;
                    while ((read = entryIn.read(buf)) != -1) {
                        checkTimeout(deadline);
                        entryBytes += read;
                        totalExtractedBytes += read;

                        if (entryBytes > zipProperties.maxSingleFileBytes()) {
                            throw new BadRequestException(
                                    "ARCHIVE_FILE_TOO_LARGE",
                                    "An individual file inside the archive exceeds the maximum size limit."
                            );
                        }
                        if (totalExtractedBytes > zipProperties.maxExtractedBytes()) {
                            throw new BadRequestException(
                                    "EXTRACTED_SIZE_EXCEEDED",
                                    "Total extracted archive size exceeds the allowed limit."
                            );
                        }
                        if (compressedSize > 0
                                && totalExtractedBytes > 1_048_576L
                                && (totalExtractedBytes / Math.max(1L, compressedSize)) > zipProperties.maxCompressionRatio()) {
                            throw new BadRequestException(
                                    "SUSPICIOUS_COMPRESSION_RATIO",
                                    "Archive compression ratio exceeds the configured safety limit."
                            );
                        }
                        out.write(buf, 0, read);
                    }
                }
            }
        }

        if (fileCount == 0) {
            throw new BadRequestException("EMPTY_ARCHIVE", "ZIP archive does not contain any extractable files.");
        }

        return new ExtractionResult(totalExtractedBytes, fileCount);
    }

    String validateAndNormalizeEntryPath(String rawName, boolean isDirectory) {
        if (rawName == null || rawName.isBlank()) {
            throw new BadRequestException("INVALID_ARCHIVE_PATH", "Archive entry name is blank.");
        }
        if (rawName.indexOf('\0') >= 0) {
            throw new BadRequestException("INVALID_ARCHIVE_PATH", "Null byte detected in archive path.");
        }
        for (int i = 0; i < rawName.length(); i++) {
            if (rawName.charAt(i) < 0x20) {
                throw new BadRequestException("INVALID_ARCHIVE_PATH", "Control character detected in archive path.");
            }
        }
        if (rawName.startsWith("/") || rawName.startsWith("\\")
                || rawName.startsWith("\\\\") || rawName.startsWith("//")
                || DRIVE_LETTER_PATTERN.matcher(rawName).matches()) {
            throw new BadRequestException("INVALID_ARCHIVE_PATH", "Absolute, drive-letter, or UNC paths are not allowed.");
        }

        String unified = rawName.replace('\\', '/');
        if (isDirectory) {
            while (unified.endsWith("/")) {
                unified = unified.substring(0, unified.length() - 1);
            }
            if (unified.isEmpty()) {
                return "";
            }
        } else if (unified.endsWith("/")) {
            throw new BadRequestException("INVALID_ARCHIVE_PATH", "File entry ends with directory separator.");
        }

        String[] rawSegments = unified.split("/", -1);
        if (rawSegments.length > zipProperties.maxDepth()) {
            throw new BadRequestException(
                    "ARCHIVE_DEPTH_EXCEEDED",
                    "Archive directory depth exceeds maximum allowed depth (" + zipProperties.maxDepth() + ")."
            );
        }

        for (String seg : rawSegments) {
            if (seg.isEmpty() || ".".equals(seg) || "..".equals(seg)) {
                throw new BadRequestException("INVALID_ARCHIVE_PATH", "Path traversal or invalid path segment rejected.");
            }
            if (seg.endsWith(" ") || seg.endsWith(".")) {
                throw new BadRequestException("INVALID_ARCHIVE_PATH", "Invalid trailing character in path segment.");
            }
            String baseName = seg.contains(".") ? seg.substring(0, seg.indexOf('.')) : seg;
            if (WINDOWS_RESERVED_NAMES.contains(baseName.toUpperCase(Locale.ROOT))) {
                throw new BadRequestException("INVALID_ARCHIVE_PATH", "Reserved filename rejected in archive.");
            }
        }

        return String.join("/", rawSegments);
    }

    private static String sanitizeOriginalFilename(String originalFilename) {
        if (originalFilename == null || originalFilename.isBlank()) {
            return "archive.zip";
        }
        String unified = originalFilename.replace('\\', '/');
        int slash = unified.lastIndexOf('/');
        String base = slash >= 0 ? unified.substring(slash + 1) : unified;
        String cleaned = base.replaceAll("[^A-Za-z0-9._-]", "_");
        if (cleaned.isBlank()) {
            return "archive.zip";
        }
        return cleaned.length() <= 160 ? cleaned : cleaned.substring(0, 160);
    }

    private static void checkTimeout(Instant deadline) {
        if (Instant.now().isAfter(deadline)) {
            throw new BadRequestException("INGESTION_TIMEOUT", "Archive processing exceeded configured timeout.");
        }
    }

    private record ArchiveWriteResult(long compressedBytes, String sha256) {
    }

    private record ExtractionResult(long extractedBytes, int fileCount) {
    }

    public static class PayloadTooLargeException extends ApiException {
        public PayloadTooLargeException(String code, String message) {
            super(HttpStatus.PAYLOAD_TOO_LARGE, code, message);
        }
    }
}
