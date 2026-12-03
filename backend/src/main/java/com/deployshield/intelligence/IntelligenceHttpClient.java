package com.deployshield.intelligence;

import com.deployshield.config.IntelligenceProperties;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import org.springframework.stereotype.Service;

/**
 * Hardened HTTP client for fixed public vulnerability intelligence providers.
 * Enforces HTTPS (unless explicitly enabled for loopback tests), redirect hop SSRF checks,
 * strict response size caps, timeouts, retry limits, exponential backoff, and HTTP 429 handling.
 */
@Service
public class IntelligenceHttpClient {

    private static final int MAX_REDIRECTS = 2;

    private final IntelligenceProperties props;
    private final HttpClient httpClient;

    public IntelligenceHttpClient(IntelligenceProperties props) {
        this.props = props;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(props.requestTimeoutSeconds()))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public byte[] get(URI uri, Map<String, String> extraHeaders) throws IOException {
        URI current = validateTargetUri(uri);
        int maxAttempts = Math.max(1, props.maxRetries() + 1);
        long backoffMs = props.initialBackoffMs();

        IOException lastError = null;
        for (int attempt = 1; attempt <= maxAttempts; attempt++) {
            try {
                return executeWithRedirects(current, extraHeaders, 0);
            } catch (RetryableStatusException ex) {
                lastError = new IOException(ex.getMessage(), ex);
                if (attempt >= maxAttempts) {
                    break;
                }
                long waitMs = Math.min(30_000L, ex.retryAfterMs() > 0 ? ex.retryAfterMs() : backoffMs);
                sleepQuietly(waitMs);
                backoffMs = Math.min(30_000L, backoffMs * 2);
            } catch (IOException ex) {
                lastError = ex;
                if (attempt >= maxAttempts) {
                    break;
                }
                sleepQuietly(Math.min(15_000L, backoffMs));
                backoffMs = Math.min(15_000L, backoffMs * 2);
            }
        }
        throw lastError != null ? lastError : new IOException("Intelligence provider request failed.");
    }

    private byte[] executeWithRedirects(URI uri, Map<String, String> extraHeaders, int redirectDepth)
            throws IOException, RetryableStatusException {
        HttpRequest.Builder builder = HttpRequest.newBuilder(uri)
                .timeout(Duration.ofSeconds(props.requestTimeoutSeconds()))
                .header("Accept", "application/json")
                .header("User-Agent", "DeployShield/0.4 (+supply-chain-intelligence)")
                .GET();
        if (extraHeaders != null) {
            extraHeaders.forEach(builder::header);
        }

        HttpResponse<InputStream> resp;
        try {
            resp = httpClient.send(builder.build(), HttpResponse.BodyHandlers.ofInputStream());
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IOException("Intelligence HTTP request interrupted.", ex);
        }

        int code = resp.statusCode();
        if (code >= 300 && code < 400) {
            closeQuietly(resp.body());
            if (redirectDepth >= MAX_REDIRECTS) {
                throw new IOException("Too many HTTP redirects from intelligence provider.");
            }
            String loc = resp.headers().firstValue("Location").orElse("");
            URI next = validateTargetUri(uri.resolve(loc));
            return executeWithRedirects(next, extraHeaders, redirectDepth + 1);
        }

        if (code == 429 || code == 503 || code == 502 || code == 504) {
            closeQuietly(resp.body());
            long retryAfterSec = resp.headers().firstValue("Retry-After")
                    .map(v -> {
                        try {
                            return Long.parseLong(v.trim());
                        } catch (NumberFormatException e) {
                            return 0L;
                        }
                    })
                    .orElse(0L);
            throw new RetryableStatusException("HTTP " + code + " rate-limited or transient unavailable",
                    Math.max(0L, retryAfterSec * 1000L));
        }

        if (code == 404) {
            closeQuietly(resp.body());
            throw new NotFoundProviderException("Record not found on provider (" + code + ").");
        }

        if (code < 200 || code >= 300) {
            closeQuietly(resp.body());
            throw new IOException("Unexpected HTTP status " + code + " from intelligence provider.");
        }

        try (InputStream is = resp.body()) {
            return readBounded(is, props.maxResponseBytes());
        }
    }

    public URI validateTargetUri(URI uri) throws IOException {
        if (uri == null || uri.getHost() == null || uri.getScheme() == null) {
            throw new IOException("Invalid intelligence provider URI.");
        }
        String scheme = uri.getScheme().toLowerCase();
        String host = uri.getHost().toLowerCase();
        if (props.allowInsecureTestUrls()
                && "http".equals(scheme)
                && ("127.0.0.1".equals(host) || "localhost".equals(host) || "::1".equals(host))) {
            return uri;
        }
        if (!"https".equals(scheme)) {
            throw new IOException("Refusing non-HTTPS external intelligence endpoint.");
        }
        try {
            InetAddress[] addrs = InetAddress.getAllByName(host);
            for (InetAddress addr : addrs) {
                if (addr.isLoopbackAddress() || addr.isLinkLocalAddress() || addr.isSiteLocalAddress()
                        || addr.isAnyLocalAddress() || addr.isMulticastAddress() || isCgnatOrMetadata(addr)) {
                    throw new IOException("Refusing private or internal address for intelligence provider: " + host);
                }
            }
        } catch (UnknownHostException ex) {
            throw new IOException("Unable to resolve intelligence provider host: " + host, ex);
        }
        return uri;
    }

    private static boolean isCgnatOrMetadata(InetAddress addr) {
        byte[] raw = addr.getAddress();
        if (raw.length == 4) {
            int b0 = raw[0] & 0xFF;
            int b1 = raw[1] & 0xFF;
            // 100.64.0.0/10 CGNAT or 169.254.0.0/16 IMDS
            if (b0 == 100 && b1 >= 64 && b1 <= 127) return true;
            if (b0 == 169 && b1 == 254) return true;
        }
        return false;
    }

    private static byte[] readBounded(InputStream is, long maxBytes) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        long total = 0L;
        int n;
        while ((n = is.read(buf)) != -1) {
            total += n;
            if (total > maxBytes) {
                throw new IOException("Intelligence provider response exceeded size limit (" + maxBytes + " bytes).");
            }
            baos.write(buf, 0, n);
        }
        return baos.toByteArray();
    }

    private static void closeQuietly(InputStream is) {
        if (is != null) {
            try { is.close(); } catch (IOException ignored) {}
        }
    }

    private static void sleepQuietly(long ms) {
        if (ms <= 0) return;
        try { Thread.sleep(ms); } catch (InterruptedException ex) { Thread.currentThread().interrupt(); }
    }

    public static class NotFoundProviderException extends IOException {
        public NotFoundProviderException(String msg) { super(msg); }
    }

    private static class RetryableStatusException extends Exception {
        private final long retryAfterMs;
        RetryableStatusException(String msg, long retryAfterMs) { super(msg); this.retryAfterMs = retryAfterMs; }
        long retryAfterMs() { return retryAfterMs; }
    }
}
