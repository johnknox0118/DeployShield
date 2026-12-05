package com.deployshield.remediation;

import com.deployshield.finding.SecretRedactor;
import java.util.Locale;

/**
 * Generates safe, read-only redacted textual previews for deterministic Dockerfile, Compose,
 * and Kubernetes configuration recommendations without modifying stored files or executing tools.
 */
public final class SafeConfigDiffGenerator {

    public record ConfigDiffPreview(
            boolean available,
            String originalSnippet,
            String proposedSnippet,
            String unifiedDiff
    ) {
        public static ConfigDiffPreview unavailable() {
            return new ConfigDiffPreview(false, null, null, null);
        }
    }

    private SafeConfigDiffGenerator() {
    }

    public static ConfigDiffPreview generateForAction(
            RemediationActionType actionType,
            String filePath,
            String fileContent,
            Integer lineStart,
            String componentName,
            String installedVersion,
            String fixedVersion
    ) {
        if (actionType == null) {
            return ConfigDiffPreview.unavailable();
        }
        String safeFile = filePath != null ? filePath.replace('\\', '/') : "config";
        String lower = safeFile.toLowerCase(Locale.ROOT);

        if (actionType == RemediationActionType.UPGRADE_COMPONENT
                && componentName != null && fixedVersion != null && !fixedVersion.isBlank()) {
            String cur = installedVersion != null ? installedVersion : "current";
            String orig = componentName + ": " + cur;
            String prop = componentName + ": " + fixedVersion;
            return new ConfigDiffPreview(true, orig, prop,
                    "--- " + safeFile + "\n+++ " + safeFile + " (proposed)\n- " + orig + "\n+ " + prop);
        }

        if (fileContent == null || fileContent.isBlank()) {
            return ConfigDiffPreview.unavailable();
        }

        if (actionType == RemediationActionType.CONFIGURE_NON_ROOT_USER && lower.contains("dockerfile")) {
            String orig = snippetAtLine(fileContent, lineStart, 6);
            String prop = orig + "\n# Add non-root user (verify runtime UID/directory ownership compatibility)\n"
                    + "RUN addgroup --system appgroup && adduser --system --ingroup appgroup appuser\nUSER appuser";
            String diff = "--- " + safeFile + "\n+++ " + safeFile + " (proposed)\n"
                    + "+RUN addgroup --system appgroup && adduser --system --ingroup appgroup appuser\n+USER appuser";
            return new ConfigDiffPreview(true, orig, prop, diff);
        }

        if (actionType == RemediationActionType.UPDATE_BASE_IMAGE && lower.contains("dockerfile")) {
            String line = exactLine(fileContent, lineStart != null ? lineStart : 1);
            if (line != null && line.toUpperCase(Locale.ROOT).startsWith("FROM ") && line.contains(":latest")) {
                String proposed = line.replace(":latest", ":<pin-explicit-supported-version-tag>");
                return new ConfigDiffPreview(true, line, proposed,
                        "--- " + safeFile + "\n+++ " + safeFile + " (proposed)\n- " + line + "\n+ " + proposed);
            }
        }

        if (actionType == RemediationActionType.DISABLE_PRIVILEGED_MODE
                && (lower.endsWith(".yml") || lower.endsWith(".yaml"))) {
            if (fileContent.contains("privileged: true")) {
                String orig = "    privileged: true";
                String prop = "    privileged: false  # Confirm container does not require host device/kernel access";
                return new ConfigDiffPreview(true, orig, prop,
                        "--- " + safeFile + "\n+++ " + safeFile + " (proposed)\n- " + orig + "\n+ " + prop);
            }
            if (fileContent.contains("hostNetwork: true") || fileContent.contains("hostPID: true")) {
                String orig = fileContent.contains("hostNetwork: true") ? "      hostNetwork: true" : "      hostPID: true";
                String prop = orig.replace("true", "false");
                return new ConfigDiffPreview(true, orig, prop,
                        "--- " + safeFile + "\n+++ " + safeFile + " (proposed)\n- " + orig + "\n+ " + prop);
            }
        }

        if (actionType == RemediationActionType.RESTRICT_CAPABILITIES && (lower.endsWith(".yml") || lower.endsWith(".yaml"))) {
            String orig = snippetAtLine(fileContent, lineStart, 5);
            String prop = orig + "\n          securityContext:\n            allowPrivilegeEscalation: false\n"
                    + "            runAsNonRoot: true\n            capabilities:\n              drop: [\"ALL\"]";
            return new ConfigDiffPreview(true, orig, prop,
                    "--- " + safeFile + "\n+++ " + safeFile + " (proposed)\n+ securityContext.allowPrivilegeEscalation: false\n+ securityContext.runAsNonRoot: true\n+ securityContext.capabilities.drop: [\"ALL\"]");
        }

        if (actionType == RemediationActionType.REMOVE_UNNECESSARY_EXPOSURE && (lower.endsWith(".yml") || lower.endsWith(".yaml"))) {
            String line = exactLine(fileContent, lineStart != null ? lineStart : 1);
            if (line != null && line.contains(":") && !line.contains("127.0.0.1")) {
                String prop = line.replaceAll("([\"']?)(\\d+:\\d+)", "$1127.0.0.1:$2") + "  # Verify reverse-proxy / ingress requirement";
                return new ConfigDiffPreview(true, line.trim(), prop.trim(),
                        "--- " + safeFile + "\n+++ " + safeFile + " (proposed)\n- " + line.trim() + "\n+ " + prop.trim());
            }
        }

        if (actionType == RemediationActionType.RESTRICT_HOST_MOUNT && (lower.contains("/var/run/docker.sock") || fileContent.contains("docker.sock"))) {
            String orig = "      - /var/run/docker.sock:/var/run/docker.sock";
            String prop = "      # Removed direct Docker socket mount; use a scoped read-only API proxy if required";
            return new ConfigDiffPreview(true, orig, prop,
                    "--- " + safeFile + "\n+++ " + safeFile + " (proposed)\n- " + orig + "\n+ " + prop);
        }

        return ConfigDiffPreview.unavailable();
    }

    private static String snippetAtLine(String content, Integer lineStart, int context) {
        String[] lines = content.split("\\R");
        int target = lineStart != null && lineStart > 0 ? Math.min(lines.length, lineStart) - 1 : 0;
        int from = Math.max(0, target - 1);
        int to = Math.min(lines.length, from + context);
        StringBuilder sb = new StringBuilder();
        for (int i = from; i < to; i++) {
            if (i > from) sb.append('\n');
            sb.append(SecretRedactor.redactText(lines[i]));
        }
        return sb.toString();
    }

    private static String exactLine(String content, int lineNum) {
        String[] lines = content.split("\\R");
        if (lineNum < 1 || lineNum > lines.length) return null;
        return SecretRedactor.redactText(lines[lineNum - 1]);
    }
}
