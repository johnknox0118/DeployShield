package com.deployshield.integration;

import com.deployshield.integration.security.IntegrationProperties;
import jakarta.servlet.http.HttpServletRequest;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Unauthenticated stateless endpoint strictly for HMAC-SHA256 verified GitHub webhooks.
 * Reads bounded raw bytes BEFORE signature verification or JSON parsing.
 */
@RestController
@RequestMapping("/api/v1/webhooks")
public class WebhookController {

    private final GitHubWebhookService webhookService;
    private final IntegrationProperties properties;

    public WebhookController(GitHubWebhookService webhookService, IntegrationProperties properties) {
        this.webhookService = webhookService;
        this.properties = properties;
    }

    @PostMapping("/github/{integrationId}")
    public ResponseEntity<Map<String, Object>> receiveGitHubWebhook(
            @PathVariable UUID integrationId,
            @RequestHeader(value = "X-Hub-Signature-256", required = false) String signatureHeader,
            @RequestHeader(value = "X-GitHub-Event", required = false) String eventType,
            @RequestHeader(value = "X-GitHub-Delivery", required = false) String deliveryId,
            HttpServletRequest request
    ) throws IOException {
        byte[] rawBody = readBoundedRawBody(request.getInputStream(), properties.maxWebhookPayloadBytes());
        Map<String, Object> result = webhookService.processGitHubWebhook(
                integrationId, signatureHeader, eventType, deliveryId, rawBody, request.getRemoteAddr()
        );
        return ResponseEntity.ok(result);
    }

    private static byte[] readBoundedRawBody(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(maxBytes, 16384));
        byte[] buf = new byte[4096];
        int total = 0;
        int read;
        while ((read = in.read(buf)) != -1) {
            total += read;
            if (total > maxBytes) {
                throw new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE,
                        "Webhook payload exceeds configured maximum size.");
            }
            out.write(buf, 0, read);
        }
        return out.toByteArray();
    }
}
