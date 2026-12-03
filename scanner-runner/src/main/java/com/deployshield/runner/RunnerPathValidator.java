package com.deployshield.runner;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Enforces strict structural validation so the web application can never supply
 * arbitrary paths, Docker mounts, commands, flags, or images to the scanner boundary.
 */
public final class RunnerPathValidator {

    private static final Pattern SOURCE_REL_PATTERN = Pattern.compile(
            "^sources/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
                    + "/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
                    + "/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    );

    private static final Pattern WORK_REL_PATTERN = Pattern.compile(
            "^scan-work/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    );

    private static final Set<String> ALLOWED_SCANNERS = Set.of("vuln", "misconfig", "secret");

    private RunnerPathValidator() {
    }

    public static UUID requireUuid(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("scanId is required.");
        }
        return UUID.fromString(raw.trim());
    }

    public static Path resolveValidatedSourceDir(Path storageRoot, String sourceRelPath) {
        if (sourceRelPath == null || !SOURCE_REL_PATTERN.matcher(sourceRelPath.trim()).matches()) {
            throw new IllegalArgumentException("Invalid relative source path.");
        }
        Path base = storageRoot.resolve("sources").toAbsolutePath().normalize();
        Path resolved = storageRoot.resolve(sourceRelPath.trim()).toAbsolutePath().normalize();
        if (!resolved.startsWith(base)) {
            throw new IllegalArgumentException("Source path escapes storage root.");
        }
        if (!Files.isDirectory(resolved)) {
            throw new IllegalArgumentException("Validated source directory does not exist.");
        }
        try {
            if (Files.exists(base)) {
                Path realBase = base.toRealPath();
                Path realResolved = resolved.toRealPath();
                if (!realResolved.startsWith(realBase)) {
                    throw new IllegalArgumentException("Source symlink escapes storage root.");
                }
            }
        } catch (IOException ex) {
            throw new IllegalArgumentException("Unable to verify real source path.");
        }
        return resolved;
    }

    public static Path resolveValidatedWorkDir(Path storageRoot, String workRelPath) {
        if (workRelPath == null || !WORK_REL_PATTERN.matcher(workRelPath.trim()).matches()) {
            throw new IllegalArgumentException("Invalid relative scan work path.");
        }
        Path base = storageRoot.resolve("scan-work").toAbsolutePath().normalize();
        Path resolved = storageRoot.resolve(workRelPath.trim()).toAbsolutePath().normalize();
        if (!resolved.startsWith(base)) {
            throw new IllegalArgumentException("Scan work path escapes storage root.");
        }
        try {
            Files.createDirectories(resolved);
            Path realBase = base.toRealPath();
            Path realResolved = resolved.toRealPath();
            if (!realResolved.startsWith(realBase)) {
                throw new IllegalArgumentException("Scan work symlink escapes storage root.");
            }
        } catch (IOException ex) {
            throw new IllegalArgumentException("Unable to prepare scan work directory.");
        }
        return resolved;
    }

    public static List<String> validateScanners(List<String> scanners) {
        if (scanners == null || scanners.isEmpty()) {
            throw new IllegalArgumentException("At least one Trivy scanner must be specified.");
        }
        Set<String> cleaned = new LinkedHashSet<>();
        for (String s : scanners) {
            if (s == null || s.isBlank()) {
                continue;
            }
            String norm = s.trim().toLowerCase(Locale.ROOT);
            if (!ALLOWED_SCANNERS.contains(norm)) {
                throw new IllegalArgumentException("Unsupported scanner specifier rejected: " + s);
            }
            cleaned.add(norm);
        }
        if (cleaned.isEmpty()) {
            throw new IllegalArgumentException("At least one valid scanner must be specified.");
        }
        return new ArrayList<>(cleaned);
    }
}
