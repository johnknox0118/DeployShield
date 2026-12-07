package com.deployshield.integration.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import org.springframework.stereotype.Component;

/**
 * Generates high-entropy opaque bearer tokens (256 bits) and hashes them with SHA-256.
 * Plaintext secrets are never stored in the database and comparisons run in constant time.
 */
@Component
public class MachineTokenHasher {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final String TOKEN_PREFIX = "dsp_m_";

    public record GeneratedToken(
            String publicCredentialId,
            String plaintextToken,
            String tokenHashHex
    ) {}

    public GeneratedToken generateToken() {
        byte[] idBytes = new byte[8];
        byte[] secretBytes = new byte[32]; // 256-bit cryptographic entropy
        SECURE_RANDOM.nextBytes(idBytes);
        SECURE_RANDOM.nextBytes(secretBytes);

        String pubId = "dsc_" + HexFormat.of().formatHex(idBytes);
        String secretPart = Base64.getUrlEncoder().withoutPadding().encodeToString(secretBytes);
        String fullToken = TOKEN_PREFIX + pubId + "_" + secretPart;
        return new GeneratedToken(pubId, fullToken, sha256Hex(fullToken));
    }

    public String sha256Hex(String plaintextToken) {
        if (plaintextToken == null || plaintextToken.isBlank()) {
            return "";
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(("deployshield-machine-token-v1:" + plaintextToken).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    public boolean constantTimeHashEquals(String aHex, String bHex) {
        if (aHex == null || bHex == null) {
            return false;
        }
        return MessageDigest.isEqual(
                aHex.getBytes(StandardCharsets.US_ASCII),
                bHex.getBytes(StandardCharsets.US_ASCII)
        );
    }

    public boolean hasValidPrefix(String token) {
        return token != null && token.startsWith(TOKEN_PREFIX) && token.length() >= 48 && token.length() <= 256;
    }
}
