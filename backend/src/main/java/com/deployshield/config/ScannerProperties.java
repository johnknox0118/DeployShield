package com.deployshield.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "deployshield.scanner")
public record ScannerProperties(
        TrivyProperties trivy,
        RunnerProperties runner,
        int maxConcurrentScans,
        int maxQueueSize,
        long timeoutSeconds,
        long maxOutputBytes,
        long dbMaxAgeHours,
        int maxSseEventsPerScan
) {
    public ScannerProperties {
        if (trivy == null) {
            trivy = new TrivyProperties(
                    true,
                    "runner",
                    "aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36",
                    null,
                    "1.5",
                    "1024m",
                    128,
                    "65532:65532",
                    180L
            );
        }
        if (runner == null) {
            runner = new RunnerProperties("http://127.0.0.1:8091", "", 5L);
        }
        if (maxConcurrentScans <= 0) {
            maxConcurrentScans = 2;
        }
        if (maxQueueSize <= 0) {
            maxQueueSize = 10;
        }
        if (timeoutSeconds <= 0) {
            timeoutSeconds = 180L;
        }
        if (maxOutputBytes <= 0) {
            maxOutputBytes = 25L * 1024L * 1024L;
        }
        if (dbMaxAgeHours <= 0) {
            dbMaxAgeHours = 48L;
        }
        if (maxSseEventsPerScan <= 0) {
            maxSseEventsPerScan = 500;
        }
    }

    public static ScannerProperties forTest(
            TrivyProperties trivy,
            int maxConcurrentScans,
            int maxQueueSize,
            long timeoutSeconds,
            long maxOutputBytes,
            long dbMaxAgeHours,
            int maxSseEventsPerScan
    ) {
        return new ScannerProperties(trivy, null, maxConcurrentScans, maxQueueSize, timeoutSeconds, maxOutputBytes, dbMaxAgeHours, maxSseEventsPerScan);
    }

    public record RunnerProperties(
            String url,
            String token,
            long connectTimeoutSeconds
    ) {
        public RunnerProperties {
            if (url == null || url.isBlank()) {
                url = "http://127.0.0.1:8091";
            }
            url = url.replaceAll("/+$", "");
            if (token == null) {
                token = "";
            }
            if (connectTimeoutSeconds <= 0) {
                connectTimeoutSeconds = 5L;
            }
        }
    }

    public record TrivyProperties(
            boolean enabled,
            String mode,
            String image,
            String cacheDir,
            String cpus,
            String memory,
            int pidsLimit,
            String containerUser,
            long dbUpdateTimeoutSeconds
    ) {
        public TrivyProperties {
            if (mode == null || mode.isBlank()) {
                mode = "runner";
            }
            if (cpus == null || cpus.isBlank()) {
                cpus = "1.5";
            }
            if (memory == null || memory.isBlank()) {
                memory = "1024m";
            }
            if (pidsLimit <= 0) {
                pidsLimit = 128;
            }
            if (containerUser == null || containerUser.isBlank()) {
                containerUser = "65532:65532";
            }
            if (dbUpdateTimeoutSeconds <= 0) {
                dbUpdateTimeoutSeconds = 180L;
            }
        }
    }
}
