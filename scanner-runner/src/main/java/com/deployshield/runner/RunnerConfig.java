package com.deployshield.runner;

import java.nio.file.Path;

public record RunnerConfig(
        String host,
        int port,
        String authToken,
        Path storageRoot,
        Path trivyCacheDir,
        String dockerBinary,
        String cosignBinary,
        String pinnedTrivyImage,
        String containerUser,
        String cpus,
        String memory,
        int pidsLimit,
        long scanTimeoutSeconds,
        long dbUpdateTimeoutSeconds
) {
    public static final String DEFAULT_PINNED_TRIVY_IMAGE =
            "aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36";

    public static RunnerConfig fromEnvironment() {
        String host = envOrDefault("DEPLOYSHIELD_RUNNER_HOST", "127.0.0.1");
        int port = parseIntOrDefault(System.getenv("DEPLOYSHIELD_RUNNER_PORT"), 8091);
        String token = System.getenv("DEPLOYSHIELD_RUNNER_TOKEN");
        if (token == null || token.isBlank() || token.trim().length() < 16) {
            throw new IllegalStateException("DEPLOYSHIELD_RUNNER_TOKEN must be configured (>= 16 chars).");
        }

        String storageRaw = envOrDefault("DEPLOYSHIELD_STORAGE_ROOT", "./storage");
        Path storageRoot = Path.of(storageRaw).toAbsolutePath().normalize();

        String cacheRaw = System.getenv("DEPLOYSHIELD_TRIVY_CACHE_DIR");
        Path cacheDir = (cacheRaw != null && !cacheRaw.isBlank())
                ? Path.of(cacheRaw).toAbsolutePath().normalize()
                : storageRoot.resolve("scanner-cache").resolve("trivy").normalize();

        return new RunnerConfig(
                host,
                port,
                token.trim(),
                storageRoot,
                cacheDir,
                envOrDefault("DEPLOYSHIELD_DOCKER_BINARY", "docker"),
                resolveCosignBinary(),
                envOrDefault("DEPLOYSHIELD_TRIVY_IMAGE", DEFAULT_PINNED_TRIVY_IMAGE),
                envOrDefault("DEPLOYSHIELD_TRIVY_CONTAINER_USER", "65532:65532"),
                envOrDefault("DEPLOYSHIELD_TRIVY_CPUS", "1.5"),
                envOrDefault("DEPLOYSHIELD_TRIVY_MEMORY", "1024m"),
                parseIntOrDefault(System.getenv("DEPLOYSHIELD_TRIVY_PIDS_LIMIT"), 128),
                parseLongOrDefault(System.getenv("DEPLOYSHIELD_SCAN_TIMEOUT_SECONDS"), 180L),
                parseLongOrDefault(System.getenv("DEPLOYSHIELD_TRIVY_DB_TIMEOUT_SECONDS"), 180L)
        );
    }

    private static String resolveCosignBinary() {
        String explicit = System.getenv("DEPLOYSHIELD_COSIGN_BINARY");
        if (explicit != null && !explicit.isBlank()) {
            return explicit.trim();
        }
        String localAppData = System.getenv("LOCALAPPDATA");
        if (localAppData != null && !localAppData.isBlank()) {
            Path wingetBin = Path.of(
                    localAppData,
                    "Microsoft",
                    "WinGet",
                    "Packages",
                    "Sigstore.Cosign_Microsoft.Winget.Source_8wekyb3d8bbwe",
                    "cosign-windows-amd64.exe"
            );
            if (java.nio.file.Files.isRegularFile(wingetBin)) {
                return wingetBin.toString();
            }
        }
        return "cosign";
    }

    private static String envOrDefault(String key, String fallback) {
        String val = System.getenv(key);
        return (val != null && !val.isBlank()) ? val.trim() : fallback;
    }

    private static int parseIntOrDefault(String raw, int fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        return Integer.parseInt(raw.trim());
    }

    private static long parseLongOrDefault(String raw, long fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        return Long.parseLong(raw.trim());
    }
}
