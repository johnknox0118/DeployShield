package com.deployshield.runner;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Sole component permitted to invoke the pinned Trivy Docker container runtime.
 */
public class DockerTrivyExecutor {

    private static final Pattern VERSION_PATTERN = Pattern.compile("Version:\\s*([^\\r\\n]+)");

    private final RunnerConfig config;
    private final ObjectMapper objectMapper;
    private final Map<UUID, ActiveJob> activeJobs = new ConcurrentHashMap<>();

    public DockerTrivyExecutor(RunnerConfig config, ObjectMapper objectMapper) {
        this.config = config;
        this.objectMapper = objectMapper;
    }

    public record ActiveJob(String containerName, Process process, AtomicBoolean cancelRequested) {}

    public record CacheMetadata(
            boolean dbPresent,
            boolean checksPresent,
            String dbVersion,
            Instant updatedAt,
            Instant nextUpdate,
            Instant downloadedAt
    ) {}

    public record HealthResult(boolean available, String scannerVersion, CacheMetadata cache, String error) {}

    public record ScanExecResult(String scannerVersion, CacheMetadata cache, String reportRelPath) {}

    public record SbomExecResult(String scannerVersion, String sbomRelPath) {}

    public static class ExecutionFailure extends RuntimeException {
        private final String errorCode;
        private final int httpStatus;

        public ExecutionFailure(int httpStatus, String errorCode, String message) {
            super(message);
            this.httpStatus = httpStatus;
            this.errorCode = errorCode;
        }

        public String getErrorCode() {
            return errorCode;
        }

        public int getHttpStatus() {
            return httpStatus;
        }
    }

    public HealthResult checkHealth() {
        CacheMetadata cache = inspectCacheMetadata();
        try {
            String version = probeVersion();
            return new HealthResult(true, version, cache, null);
        } catch (ExecutionFailure ex) {
            return new HealthResult(false, null, cache, ex.getMessage());
        }
    }

    public String probeVersion() {
        String containerName = "deployshield-trivy-ver-" + UUID.randomUUID().toString().substring(0, 8);
        List<String> cmd = List.of(
                config.dockerBinary(),
                "run", "--rm", "--init",
                "--name", containerName,
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "--network=none",
                "--pids-limit=32",
                "--memory=256m",
                "--user", config.containerUser(),
                config.pinnedTrivyImage(),
                "--version"
        );
        String out = runBounded(null, cmd, containerName, 15L);
        Matcher m = VERSION_PATTERN.matcher(out);
        return m.find() ? m.group(1).trim() : "unknown";
    }

    public CacheMetadata inspectCacheMetadata() {
        Path cacheDir = ensureCacheDir();
        Path dbFile = cacheDir.resolve("db").resolve("trivy.db");
        Path metaFile = cacheDir.resolve("db").resolve("metadata.json");
        Path policyDir = cacheDir.resolve("policy").resolve("content");

        boolean dbPresent = Files.isRegularFile(dbFile) && Files.isRegularFile(metaFile);
        boolean checksPresent = Files.isDirectory(policyDir);
        if (!dbPresent) {
            return new CacheMetadata(false, checksPresent, null, null, null, null);
        }
        try {
            JsonNode meta = objectMapper.readTree(metaFile.toFile());
            String schema = meta.has("Version") ? "schema-v" + meta.path("Version").asInt() : null;
            Instant updatedAt = parseInstant(meta.path("UpdatedAt").asText(null));
            Instant nextUpdate = parseInstant(meta.path("NextUpdate").asText(null));
            Instant downloadedAt = parseInstant(meta.path("DownloadedAt").asText(null));
            String fullVersion = updatedAt != null
                    ? (schema != null ? schema + "@" + updatedAt : updatedAt.toString())
                    : schema;
            return new CacheMetadata(true, checksPresent, fullVersion, updatedAt, nextUpdate, downloadedAt);
        } catch (IOException ex) {
            return new CacheMetadata(false, checksPresent, null, null, null, null);
        }
    }

    public CacheMetadata updateDbCache() {
        Path cacheDir = ensureCacheDir();
        String containerName = "deployshield-trivy-db-" + UUID.randomUUID().toString().substring(0, 8);
        List<String> dbCmd = List.of(
                config.dockerBinary(),
                "run", "--rm", "--init",
                "--name", containerName,
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "--tmpfs", "/tmp:rw,noexec,nosuid,size=1024m",
                "--mount", "type=bind,src=" + config.toHostMountPath(cacheDir) + ",dst=/scan/cache",
                config.pinnedTrivyImage(),
                "image", "--download-db-only", "--cache-dir", "/scan/cache", "--no-progress"
        );
        runBounded(null, dbCmd, containerName, config.dbUpdateTimeoutSeconds());

        Path emptyInput = null;
        try {
            Path warmBase = config.storageRoot().resolve("scanner-cache");
            Files.createDirectories(warmBase);
            emptyInput = Files.createTempDirectory(warmBase, "ds-checks-warm-");
            String warmName = "deployshield-trivy-chk-" + UUID.randomUUID().toString().substring(0, 8);
            List<String> chkCmd = List.of(
                    config.dockerBinary(),
                    "run", "--rm", "--init",
                    "--name", warmName,
                    "--read-only",
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges:true",
                    "--tmpfs", "/tmp:rw,noexec,nosuid,size=512m",
                    "--mount", "type=bind,src=" + config.toHostMountPath(cacheDir) + ",dst=/scan/cache",
                    "--mount", "type=bind,src=" + config.toHostMountPath(emptyInput) + ",dst=/scan/input,readonly",
                    config.pinnedTrivyImage(),
                    "fs", "--scanners", "misconfig", "--skip-db-update", "--skip-java-db-update",
                    "--cache-dir", "/scan/cache", "--format", "json", "--output", "/tmp/warm.json", "--no-progress",
                    "/scan/input"
            );
            runBounded(null, chkCmd, warmName, config.dbUpdateTimeoutSeconds());
        } catch (IOException ex) {
            throw new ExecutionFailure(500, "CACHE_WARMUP_FAILED", "Unable to prepare cache warmup directory.");
        } finally {
            deleteQuietly(emptyInput);
        }
        return inspectCacheMetadata();
    }

    public ScanExecResult executeScan(UUID scanId, String sourceRelPath, String workRelPath, List<String> scanners) {
        Path sourceDir = RunnerPathValidator.resolveValidatedSourceDir(config.storageRoot(), sourceRelPath);
        Path workDir = RunnerPathValidator.resolveValidatedWorkDir(config.storageRoot(), workRelPath);
        List<String> cleanScanners = RunnerPathValidator.validateScanners(scanners);
        Path cacheDir = ensureCacheDir();

        CacheMetadata meta = inspectCacheMetadata();
        if (!meta.dbPresent()) {
            throw new ExecutionFailure(503, "TRIVY_DB_MISSING",
                    "Trivy vulnerability database cache is missing. Trigger an admin DB update first.");
        }

        String version = probeVersion();
        String containerName = "deployshield-trivy-" + scanId.toString().substring(0, 8);
        List<String> cmd = buildHardenedScanArgs(containerName, sourceDir, cacheDir, workDir);
        cmd.add("fs");
        cmd.add("--scanners");
        cmd.add(String.join(",", cleanScanners));
        cmd.add("--offline-scan");
        cmd.add("--skip-db-update");
        cmd.add("--skip-java-db-update");
        cmd.add("--cache-dir");
        cmd.add("/scan/cache");
        cmd.add("--format");
        cmd.add("json");
        cmd.add("--output");
        cmd.add("/scan/output/trivy-report.json");
        cmd.add("--no-progress");
        cmd.add("/scan/input");

        runBounded(scanId, cmd, containerName, config.scanTimeoutSeconds());
        return new ScanExecResult(version, inspectCacheMetadata(), workRelPath + "/trivy-report.json");
    }

    public SbomExecResult executeSbom(UUID scanId, String sourceRelPath, String workRelPath) {
        Path sourceDir = RunnerPathValidator.resolveValidatedSourceDir(config.storageRoot(), sourceRelPath);
        Path workDir = RunnerPathValidator.resolveValidatedWorkDir(config.storageRoot(), workRelPath);
        Path cacheDir = ensureCacheDir();
        String version = probeVersion();

        String containerName = "deployshield-trivy-sbom-" + scanId.toString().substring(0, 8);
        List<String> cmd = buildHardenedScanArgs(containerName, sourceDir, cacheDir, workDir);
        cmd.add("fs");
        cmd.add("--offline-scan");
        cmd.add("--skip-db-update");
        cmd.add("--skip-java-db-update");
        cmd.add("--cache-dir");
        cmd.add("/scan/cache");
        cmd.add("--format");
        cmd.add("cyclonedx");
        cmd.add("--output");
        cmd.add("/scan/output/sbom.cdx.json");
        cmd.add("--no-progress");
        cmd.add("/scan/input");

        runBounded(scanId, cmd, containerName, config.scanTimeoutSeconds());
        return new SbomExecResult(version, workRelPath + "/sbom.cdx.json");
    }

    public ScanExecResult executeImageScan(UUID artifactScanId, String artifactRelPath, String workRelPath) {
        Path imageTar = RunnerPathValidator.resolveValidatedArtifactArchive(config.storageRoot(), artifactRelPath);
        Path workDir = RunnerPathValidator.resolveValidatedArtifactWorkDir(config.storageRoot(), workRelPath);
        Path cacheDir = ensureCacheDir();
        CacheMetadata cache = inspectCacheMetadata();
        String version = probeVersion();

        String containerName = "deployshield-trivy-img-" + artifactScanId.toString().substring(0, 8);
        List<String> cmd = buildHardenedImageScanArgs(containerName, imageTar, cacheDir, workDir);
        cmd.add("image");
        cmd.add("--input");
        cmd.add("/scan/image.tar");
        cmd.add("--offline-scan");
        cmd.add("--skip-db-update");
        cmd.add("--skip-java-db-update");
        cmd.add("--cache-dir");
        cmd.add("/scan/cache");
        cmd.add("--scanners");
        cmd.add("vuln,secret");
        cmd.add("--format");
        cmd.add("json");
        cmd.add("--output");
        cmd.add("/scan/output/image-report.json");
        cmd.add("--no-progress");

        runBounded(artifactScanId, cmd, containerName, config.scanTimeoutSeconds());
        return new ScanExecResult(version, cache, workRelPath + "/image-report.json");
    }

    public SbomExecResult executeImageSbom(UUID artifactScanId, String artifactRelPath, String workRelPath) {
        Path imageTar = RunnerPathValidator.resolveValidatedArtifactArchive(config.storageRoot(), artifactRelPath);
        Path workDir = RunnerPathValidator.resolveValidatedArtifactWorkDir(config.storageRoot(), workRelPath);
        Path cacheDir = ensureCacheDir();
        String version = probeVersion();

        String containerName = "deployshield-trivy-isbom-" + artifactScanId.toString().substring(0, 8);
        List<String> cmd = buildHardenedImageScanArgs(containerName, imageTar, cacheDir, workDir);
        cmd.add("image");
        cmd.add("--input");
        cmd.add("/scan/image.tar");
        cmd.add("--offline-scan");
        cmd.add("--skip-db-update");
        cmd.add("--skip-java-db-update");
        cmd.add("--cache-dir");
        cmd.add("/scan/cache");
        cmd.add("--format");
        cmd.add("cyclonedx");
        cmd.add("--output");
        cmd.add("/scan/output/image-sbom.cdx.json");
        cmd.add("--no-progress");

        runBounded(artifactScanId, cmd, containerName, config.scanTimeoutSeconds());
        return new SbomExecResult(version, workRelPath + "/image-sbom.cdx.json");
    }

    public boolean cancel(UUID scanId) {
        ActiveJob job = activeJobs.get(scanId);
        if (job == null) {
            return false;
        }
        job.cancelRequested().set(true);
        terminateContainer(job.containerName(), job.process());
        return true;
    }

    private List<String> buildHardenedScanArgs(String containerName, Path sourceDir, Path cacheDir, Path workDir) {
        List<String> cmd = new ArrayList<>();
        cmd.add(config.dockerBinary());
        cmd.add("run");
        cmd.add("--rm");
        cmd.add("--init");
        cmd.add("--name");
        cmd.add(containerName);
        cmd.add("--read-only");
        cmd.add("--cap-drop=ALL");
        cmd.add("--security-opt=no-new-privileges:true");
        cmd.add("--network=none");
        cmd.add("--pids-limit=" + config.pidsLimit());
        cmd.add("--cpus=" + config.cpus());
        cmd.add("--memory=" + config.memory());
        cmd.add("--memory-swap=" + config.memory());
        cmd.add("--user");
        cmd.add(config.containerUser());
        cmd.add("--tmpfs");
        cmd.add("/tmp:rw,noexec,nosuid,size=256m");
        cmd.add("--mount");
        cmd.add("type=bind,src=" + config.toHostMountPath(sourceDir) + ",dst=/scan/input,readonly");
        cmd.add("--mount");
        cmd.add("type=bind,src=" + config.toHostMountPath(cacheDir) + ",dst=/scan/cache");
        cmd.add("--mount");
        cmd.add("type=bind,src=" + config.toHostMountPath(workDir) + ",dst=/scan/output");
        cmd.add(config.pinnedTrivyImage());
        return cmd;
    }

    private List<String> buildHardenedImageScanArgs(String containerName, Path imageTar, Path cacheDir, Path workDir) {
        List<String> cmd = new ArrayList<>();
        cmd.add(config.dockerBinary());
        cmd.add("run");
        cmd.add("--rm");
        cmd.add("--init");
        cmd.add("--name");
        cmd.add(containerName);
        cmd.add("--read-only");
        cmd.add("--cap-drop=ALL");
        cmd.add("--security-opt=no-new-privileges:true");
        cmd.add("--network=none");
        cmd.add("--pids-limit=" + config.pidsLimit());
        cmd.add("--cpus=" + config.cpus());
        cmd.add("--memory=" + config.memory());
        cmd.add("--memory-swap=" + config.memory());
        cmd.add("--user");
        cmd.add(config.containerUser());
        cmd.add("--tmpfs");
        cmd.add("/tmp:rw,noexec,nosuid,size=512m");
        cmd.add("--mount");
        cmd.add("type=bind,src=" + config.toHostMountPath(imageTar) + ",dst=/scan/image.tar,readonly");
        cmd.add("--mount");
        cmd.add("type=bind,src=" + config.toHostMountPath(cacheDir) + ",dst=/scan/cache");
        cmd.add("--mount");
        cmd.add("type=bind,src=" + config.toHostMountPath(workDir) + ",dst=/scan/output");
        cmd.add(config.pinnedTrivyImage());
        return cmd;
    }

    private String runBounded(UUID scanId, List<String> command, String containerName, long timeoutSeconds) {
        ProcessBuilder pb = new ProcessBuilder(command);
        pb.redirectErrorStream(true);
        Process process;
        try {
            process = pb.start();
        } catch (IOException ex) {
            throw new ExecutionFailure(503, "SCANNER_UNAVAILABLE", "Unable to launch scanner container runtime.");
        }

        AtomicBoolean cancelled = new AtomicBoolean(false);
        if (scanId != null) {
            activeJobs.put(scanId, new ActiveJob(containerName, process, cancelled));
        }

        StringBuilder boundedOutput = new StringBuilder();
        Thread reader = Thread.ofVirtual().start(() -> {
            try (InputStream is = process.getInputStream()) {
                byte[] buf = new byte[4096];
                int read;
                while ((read = is.read(buf)) != -1) {
                    if (boundedOutput.length() < 8192) {
                        String chunk = new String(buf, 0, read, StandardCharsets.UTF_8);
                        int remain = 8192 - boundedOutput.length();
                        boundedOutput.append(chunk, 0, Math.min(remain, chunk.length()));
                    }
                }
            } catch (IOException ignored) {
            }
        });

        long deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(Math.max(2L, timeoutSeconds));
        try {
            while (!process.waitFor(200, TimeUnit.MILLISECONDS)) {
                if (cancelled.get()) {
                    terminateContainer(containerName, process);
                    throw new ExecutionFailure(409, "SCAN_CANCELLED", "Scan was cancelled during execution.");
                }
                if (System.nanoTime() > deadlineNanos) {
                    terminateContainer(containerName, process);
                    throw new ExecutionFailure(504, "SCAN_TIMED_OUT", "Scanner execution exceeded the configured timeout.");
                }
            }
            reader.join(2000);
            if (cancelled.get()) {
                throw new ExecutionFailure(409, "SCAN_CANCELLED", "Scan was cancelled during execution.");
            }
            int exit = process.exitValue();
            if (exit != 0) {
                throw new ExecutionFailure(502, "SCANNER_EXECUTION_FAILED",
                        "Scanner worker exited with status " + exit + ".");
            }
            return boundedOutput.toString().trim();
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            terminateContainer(containerName, process);
            throw new ExecutionFailure(409, "SCAN_CANCELLED", "Scanner execution thread was interrupted.");
        } finally {
            if (scanId != null) {
                activeJobs.remove(scanId);
            }
        }
    }

    private void terminateContainer(String containerName, Process process) {
        if (containerName != null && !containerName.isBlank()) {
            try {
                new ProcessBuilder(config.dockerBinary(), "rm", "-f", containerName)
                        .redirectErrorStream(true)
                        .start()
                        .waitFor(5, TimeUnit.SECONDS);
            } catch (Exception ignored) {
            }
        }
        process.destroyForcibly();
    }

    private Path ensureCacheDir() {
        try {
            Files.createDirectories(config.trivyCacheDir());
        } catch (IOException ignored) {
        }
        return config.trivyCacheDir();
    }

    private static Instant parseInstant(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return Instant.parse(raw);
        } catch (Exception ex) {
            return null;
        }
    }

    private static void deleteQuietly(Path dir) {
        if (dir == null || !Files.exists(dir)) {
            return;
        }
        try (var walk = Files.walk(dir)) {
            walk.sorted((a, b) -> b.compareTo(a)).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                }
            });
        } catch (IOException ignored) {
        }
    }
}
