package com.deployshield.integration.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Locale;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Component;

/**
 * Verifies GitHub X-Hub-Signature-256 HMAC-SHA256 signatures over exact raw payload bytes
 * in constant time.
 */
@Component
public class WebhookSignatureVerifier {

    private static final String PREFIX = "sha256=";

    public boolean verifyGitHubSha256(String secret, byte[] rawBody, String signatureHeader) {
        if (secret == null || secret.isBlank() || rawBody == null || signatureHeader == null) {
            return false;
        }
        String trimmedHeader = signatureHeader.trim();
        if (!trimmedHeader.startsWith(PREFIX)) {
            return false;
        }
        String providedHex = trimmedHeader.substring(PREFIX.length()).toLowerCase(Locale.ROOT);
        if (providedHex.length() != 64) {
            return false;
        }

        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] expectedDigest = mac.doFinal(rawBody);
            String expectedHex = HexFormat.of().formatHex(expectedDigest);
            return MessageDigest.isEqual(
                    expectedHex.getBytes(StandardCharsets.US_ASCII),
                    providedHex.getBytes(StandardCharsets.US_ASCII)
            );
        } catch (Exception ex) {
            return false;
        }
    }

    public String computeGitHubSha256Header(String secret, byte[] rawBody) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return PREFIX + HexFormat.of().formatHex(mac.doFinal(rawBody));
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to compute HMAC-SHA256", ex);
        }
    }

    public String sha256PayloadHex(byte[] rawBody) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(rawBody != null ? rawBody : new byte[0]);
            return HexFormat.of().formatHex(digest);
        } catch (Exception ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }
}
