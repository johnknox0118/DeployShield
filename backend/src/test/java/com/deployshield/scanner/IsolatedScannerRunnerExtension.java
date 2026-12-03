package com.deployshield.scanner;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * Starts the external deployshield-scanner-runner process for backend integration tests
 * so the Spring Boot test JVM exercises the genuine out-of-process HTTP execution boundary.
 */
public final class IsolatedScannerRunnerExtension {

    private static volatile Process process;
    private static volatile String url;
    private static volatile String token;

    private IsolatedScannerRunnerExtension() {
    }

    public static synchronized void ensureStarted() throws Exception {
        if (process != null && process.isAlive()) {
            return;
        }
        Path jar = Path.of("..", "scanner-runner", "target", "deployshield-scanner-runner.jar")
                .toAbsolutePath().normalize();
        if (!Files.isRegularFile(jar)) {
            throw new IllegalStateException("Expected built scanner-runner JAR at: " + jar
                    + ". Build with: .\\backend\\mvnw.cmd -f scanner-runner\\pom.xml package");
        }

        byte[] rand = new byte[24];
        new SecureRandom().nextBytes(rand);
        token = HexFormat.of().formatHex(rand);

        Path testStorage = Path.of(".", "target", "test-storage").toAbsolutePath().normalize();
        Path cacheDir = Path.of("..", "storage", "scanner-cache", "trivy").toAbsolutePath().normalize();
        Files.createDirectories(testStorage.resolve("sources"));
        Files.createDirectories(testStorage.resolve("scan-work"));

        String javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        ProcessBuilder pb = new ProcessBuilder(javaBin, "-jar", jar.toString());
        Map<String, String> env = pb.environment();
        env.put("DEPLOYSHIELD_RUNNER_HOST", "127.0.0.1");
        env.put("DEPLOYSHIELD_RUNNER_PORT", "0");
        env.put("DEPLOYSHIELD_RUNNER_TOKEN", token);
        env.put("DEPLOYSHIELD_STORAGE_ROOT", testStorage.toString());
        env.put("DEPLOYSHIELD_TRIVY_CACHE_DIR", cacheDir.toString());
        pb.redirectErrorStream(true);

        process = pb.start();
        Runtime.getRuntime().addShutdownHook(new Thread(IsolatedScannerRunnerExtension::stop));

        BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8));
        long deadline = System.currentTimeMillis() + 15_000L;
        int port = -1;
        while (System.currentTimeMillis() < deadline) {
            String line = reader.readLine();
            if (line == null) {
                break;
            }
            if (line.startsWith("SCANNER_RUNNER_READY port=")) {
                port = Integer.parseInt(line.substring("SCANNER_RUNNER_READY port=".length()).trim());
                break;
            }
        }
        if (port <= 0) {
            stop();
            throw new IllegalStateException("External scanner-runner failed to bind within timeout.");
        }
        Thread.ofVirtual().start(() -> {
            try {
                while (reader.readLine() != null) {
                    // Drain runner stdout continuously so child OS pipes never fill
                }
            } catch (Exception ignored) {
            }
        });
        url = "http://127.0.0.1:" + port;
    }

    public static String getUrl() {
        return url;
    }

    public static String getToken() {
        return token;
    }

    public static synchronized void stop() {
        if (process != null) {
            process.destroy();
            try {
                if (!process.waitFor(3, TimeUnit.SECONDS)) {
                    process.destroyForcibly();
                }
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                process.destroyForcibly();
            }
            process = null;
        }
    }
}
