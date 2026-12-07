package com.deployshield.integration.security;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Encrypts webhook HMAC verification secrets at rest using AES-256-GCM.
 * Unlike one-way hashed machine bearer tokens, HMAC signature verification
 * requires server-side retrieval of the shared secret.
 */
@Component
public class WebhookSecretCryptoService {

    private static final Logger log = LoggerFactory.getLogger(WebhookSecretCryptoService.class);
    private static final int IV_LENGTH_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final SecretKey secretKey;

    public WebhookSecretCryptoService(IntegrationProperties properties) {
        byte[] keyBytes;
        String configured = properties != null ? properties.webhookMasterKey() : null;
        if (configured != null && !configured.isBlank()) {
            try {
                byte[] decoded = Base64.getDecoder().decode(configured.trim());
                if (decoded.length == 32) {
                    keyBytes = decoded;
                } else {
                    keyBytes = MessageDigest.getInstance("SHA-256").digest(configured.getBytes(StandardCharsets.UTF_8));
                }
            } catch (Exception ex) {
                throw new IllegalStateException("Invalid webhookMasterKey configuration.", ex);
            }
        } else {
            // Ephemeral process-scoped key fallback for local/test when env var is omitted
            log.warn("DEPLOYSHIELD_WEBHOOK_MASTER_KEY not set; using ephemeral in-memory AES-256 key (not suitable for multi-restart persistence).");
            keyBytes = new byte[32];
            SECURE_RANDOM.nextBytes(keyBytes);
        }
        this.secretKey = new SecretKeySpec(keyBytes, "AES");
    }

    public String encrypt(String plaintextSecret) {
        try {
            byte[] iv = new byte[IV_LENGTH_BYTES];
            SECURE_RANDOM.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, new GCMParameterSpec(TAG_BITS, iv));
            byte[] cipherBytes = cipher.doFinal(plaintextSecret.getBytes(StandardCharsets.UTF_8));
            ByteBuffer bb = ByteBuffer.allocate(iv.length + cipherBytes.length);
            bb.put(iv);
            bb.put(cipherBytes);
            return Base64.getEncoder().encodeToString(bb.array());
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to encrypt webhook secret.", ex);
        }
    }

    public String decrypt(String encodedCiphertext) {
        try {
            byte[] raw = Base64.getDecoder().decode(encodedCiphertext);
            if (raw.length <= IV_LENGTH_BYTES) {
                throw new IllegalArgumentException("Malformed ciphertext");
            }
            byte[] iv = new byte[IV_LENGTH_BYTES];
            byte[] cipherBytes = new byte[raw.length - IV_LENGTH_BYTES];
            System.arraycopy(raw, 0, iv, 0, iv.length);
            System.arraycopy(raw, iv.length, cipherBytes, 0, cipherBytes.length);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, secretKey, new GCMParameterSpec(TAG_BITS, iv));
            return new String(cipher.doFinal(cipherBytes), StandardCharsets.UTF_8);
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to decrypt webhook secret (check master key parity).", ex);
        }
    }
}
