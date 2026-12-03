package com.deployshield.finding;

import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Redacts credentials, private keys, bearer tokens, URL userinfo, and secret assignment values
 * before any finding evidence, audit record, log message, or SSE payload is persisted or returned.
 */
public final class SecretRedactor {

    private static final int MAX_EVIDENCE_LENGTH = 500;

    private static final Pattern URL_CREDENTIAL_PATTERN =
            Pattern.compile("(https?://)([^/\\s:@]+):([^/\\s@]+)@");

    private static final Pattern BEARER_PATTERN =
            Pattern.compile("(?i)(authorization\\s*[:=]\\s*(?:bearer|basic|token)\\s+|bearer\\s+)([A-Za-z0-9._~+/=-]{6,})");

    private static final Pattern PRIVATE_KEY_BLOCK_PATTERN =
            Pattern.compile("(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----");

    private static final Pattern KV_SECRET_PATTERN =
            Pattern.compile("(?i)\\b([A-Z0-9_.-]*(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|CLIENT_SECRET|CREDENTIAL|AUTH_KEY|SIGNING_KEY)[A-Z0-9_.-]*)\\s*([:=])\\s*(['\"]?)([^\\s'\"#]{3,}|[^'\"#]{3,}?)\\3");

    private static final List<Pattern> KNOWN_PREFIX_PATTERNS = List.of(
            Pattern.compile("\\b(gh[pousr]_[A-Za-z0-9_]{8,})\\b"),
            Pattern.compile("\\b(glpat-[A-Za-z0-9_-]{8,})\\b"),
            Pattern.compile("\\b(AKIA[0-9A-Z]{8,})\\b"),
            Pattern.compile("\\b(ASIA[0-9A-Z]{8,})\\b"),
            Pattern.compile("\\b(sk-[A-Za-z0-9_-]{12,})\\b"),
            Pattern.compile("\\b(xox[baprs]-[A-Za-z0-9-]{8,})\\b")
    );

    private SecretRedactor() {
    }

    public static String redactText(String input) {
        if (input == null) {
            return null;
        }
        String sanitized = PRIVATE_KEY_BLOCK_PATTERN.matcher(input)
                .replaceAll("-----BEGIN PRIVATE KEY-----[REDACTED]-----END PRIVATE KEY-----");
        sanitized = URL_CREDENTIAL_PATTERN.matcher(sanitized)
                .replaceAll("$1[REDACTED]:[REDACTED]@");
        sanitized = BEARER_PATTERN.matcher(sanitized)
                .replaceAll("$1[REDACTED]");
        sanitized = KV_SECRET_PATTERN.matcher(sanitized)
                .replaceAll(mr -> {
                    String key = Matcher.quoteReplacement(mr.group(1));
                    String sep = Matcher.quoteReplacement(mr.group(2));
                    String quote = Matcher.quoteReplacement(mr.group(3));
                    return key + sep + quote + "[REDACTED]" + quote;
                });
        for (Pattern tokenPattern : KNOWN_PREFIX_PATTERNS) {
            sanitized = tokenPattern.matcher(sanitized)
                    .replaceAll(mr -> maskPrefix(mr.group(1)));
        }
        if (sanitized.length() > MAX_EVIDENCE_LENGTH) {
            return sanitized.substring(0, MAX_EVIDENCE_LENGTH - 3) + "...";
        }
        return sanitized;
    }

    public static String formatRedactedSecretEvidence(String ruleId, String title, String filePath, Integer line) {
        String loc = filePath != null ? filePath + (line != null ? ":" + line : "") : "source";
        String rule = ruleId != null && !ruleId.isBlank() ? ruleId : "secret-rule";
        String desc = title != null && !title.isBlank() ? title : "Potential hardcoded secret";
        return desc + " detected at " + loc + " (rule " + rule + "; matched credential value redacted and never stored).";
    }

    private static String maskPrefix(String token) {
        if (token == null || token.length() <= 6) {
            return "[REDACTED]";
        }
        int visible = Math.min(4, token.length() / 4);
        return Matcher.quoteReplacement(token.substring(0, visible) + "***[REDACTED]");
    }
}
