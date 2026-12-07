package com.deployshield.artifact.oci;

import com.deployshield.artifact.model.ArtifactRegistryEntity;
import com.deployshield.artifact.model.RegistryAuthMode;
import com.deployshield.config.ArtifactProperties;
import com.deployshield.integration.security.WebhookSecretCryptoService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.springframework.stereotype.Component;

/**
 * SSRF-guarded OCI Distribution v2 client that resolves manifests, validates every SHA-256
 * manifest/config/layer digest from received bytes, and materializes a verifiable OCI layout archive.
 */
@Component
public class OciRegistryClient {

    private static final String ACCEPT_MANIFEST_HEADERS = String.join(", ",
            "application/vnd.oci.image.index.v1+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.v2+json"
    );

    private static final Pattern BEARER_PARAM = Pattern.compile("([a-zA-Z]+)=\"([^\"]*)\"");

    public record AcquiredOciArtifact(
            String resolvedManifestDigest,
            String manifestMediaType,
            boolean multiPlatformIndex,
            String architecture,
            String osName,
            String configDigest,
            String configMediaType,
            List<String> layerDigests,
            long compressedSizeBytes,
            String archiveSha256
    ) {}

    public record RegistryProbeResult(
            boolean reachable,
            int statusCode,
            String message
    ) {}

    public static class RegistryAccessException extends RuntimeException {
        private final String errorCode;

        public RegistryAccessException(String errorCode, String message) {
            super(message);
            this.errorCode = errorCode;
        }

        public RegistryAccessException(String errorCode, String message, Throwable cause) {
            super(message, cause);
            this.errorCode = errorCode;
        }

        public String getErrorCode() {
            return errorCode;
        }
    }

    private final ArtifactProperties artifactProperties;
    private final WebhookSecretCryptoService cryptoService;
    private final ObjectMapper objectMapper;

    public OciRegistryClient(
            ArtifactProperties artifactProperties,
            WebhookSecretCryptoService cryptoService,
            ObjectMapper objectMapper
    ) {
        this.artifactProperties = artifactProperties;
        this.cryptoService = cryptoService;
        this.objectMapper = objectMapper;
    }

    public RegistryProbeResult probeConnectivity(ArtifactRegistryEntity registry) {
        validateRegistryTarget(registry);
        HttpClient client = buildClient(registry);
        URI pingUri = URI.create(trimTrailingSlash(registry.getBaseUrl()) + "/v2/");
        try {
            HttpResponse<Void> resp = sendWithOptionalBearerAuth(client, registry, pingUri, HttpResponse.BodyHandlers.discarding());
            int code = resp.statusCode();
            if (code == 200) {
                return new RegistryProbeResult(true, code, "OCI v2 registry API reachable and authenticated.");
            }
            return new RegistryProbeResult(false, code, "OCI v2 registry ping returned HTTP " + code + ".");
        } catch (RegistryAccessException ex) {
            return new RegistryProbeResult(false, 0, ex.getMessage());
        }
    }

    public AcquiredOciArtifact acquireAndVerifyOciArchive(
            ArtifactRegistryEntity registry,
            OciReferenceParser.ParsedOciRef ref,
            Path outputArchiveTar
    ) {
        validateRegistryTarget(registry);
        if (!ref.registryHost().equalsIgnoreCase(registry.getRegistryHost())) {
            throw new RegistryAccessException("REGISTRY_HOST_MISMATCH",
                    "Image host " + ref.registryHost() + " does not match configured registry host " + registry.getRegistryHost());
        }

        HttpClient client = buildClient(registry);
        String baseUrl = trimTrailingSlash(registry.getBaseUrl());

        ManifestFetch rootManifest = fetchAndVerifyManifest(
                client, registry, baseUrl, ref.repositoryName(), ref.referenceForPull(), ref.explicitDigest());

        boolean multiPlatformIndex = isIndexMediaType(rootManifest.mediaType(), rootManifest.json());
        ManifestFetch platformManifest = rootManifest;
        String arch = null;
        String os = null;

        if (multiPlatformIndex) {
            JsonNode chosen = selectPlatformDescriptor(rootManifest.json());
            if (chosen == null) {
                throw new RegistryAccessException("NO_SUPPORTED_PLATFORM",
                        "Multi-platform index contained no runnable platform manifest.");
            }
            String subDigest = chosen.path("digest").asText(null);
            if (subDigest == null || !subDigest.startsWith("sha256:")) {
                throw new RegistryAccessException("INVALID_INDEX_MANIFEST", "Platform manifest descriptor lacks valid sha256 digest.");
            }
            arch = chosen.path("platform").path("architecture").asText(null);
            os = chosen.path("platform").path("os").asText(null);
            platformManifest = fetchAndVerifyManifest(
                    client, registry, baseUrl, ref.repositoryName(), subDigest, subDigest);
        }

        String configDigest = platformManifest.json().path("config").path("digest").asText(null);
        String configMediaType = platformManifest.json().path("config").path("mediaType").asText("application/vnd.oci.image.config.v1+json");
        if (configDigest == null || !configDigest.startsWith("sha256:")) {
            throw new RegistryAccessException("INVALID_MANIFEST_CONFIG", "Container manifest lacks valid sha256 config digest.");
        }

        List<String> layerDigests = new ArrayList<>();
        JsonNode layersNode = platformManifest.json().path("layers");
        if (!layersNode.isArray() || layersNode.isEmpty()) {
            throw new RegistryAccessException("INVALID_MANIFEST_LAYERS", "Container manifest contains no filesystem layers.");
        }
        for (JsonNode layer : layersNode) {
            String ld = layer.path("digest").asText(null);
            if (ld == null || !ld.startsWith("sha256:")) {
                throw new RegistryAccessException("INVALID_LAYER_DIGEST", "Manifest layer lacks sha256 digest.");
            }
            layerDigests.add(ld);
        }

        Path stagingDir = null;
        try {
            stagingDir = Files.createTempDirectory("ds-oci-stage-");
            long totalBytes = platformManifest.rawBytes().length;

            Path configFile = stagingDir.resolve("config.blob");
            long cfgSize = downloadAndVerifyBlob(client, registry, baseUrl, ref.repositoryName(), configDigest, configFile, totalBytes);
            totalBytes += cfgSize;

            try {
                JsonNode cfgJson = objectMapper.readTree(configFile.toFile());
                if (arch == null) {
                    arch = cfgJson.path("architecture").asText(null);
                }
                if (os == null) {
                    os = cfgJson.path("os").asText(null);
                }
            } catch (Exception ignored) {
            }

            Map<String, Path> downloadedBlobs = new LinkedHashMap<>();
            downloadedBlobs.put(platformManifest.verifiedDigest(), writeTempBytes(stagingDir, "manifest.blob", platformManifest.rawBytes()));
            downloadedBlobs.put(configDigest, configFile);

            int idx = 0;
            for (String layerDigest : layerDigests) {
                Path layerFile = stagingDir.resolve("layer-" + (idx++) + ".blob");
                long layerBytes = downloadAndVerifyBlob(client, registry, baseUrl, ref.repositoryName(), layerDigest, layerFile, totalBytes);
                totalBytes += layerBytes;
                downloadedBlobs.put(layerDigest, layerFile);
            }

            Files.createDirectories(outputArchiveTar.getParent());
            String archiveSha256 = buildOciLayoutTar(
                    outputArchiveTar,
                    platformManifest,
                    ref.registryHost() + "/" + ref.repositoryName() + ":" + (ref.requestedTag() != null ? ref.requestedTag() : "verified"),
                    configDigest,
                    layerDigests,
                    downloadedBlobs
            );

            return new AcquiredOciArtifact(
                    rootManifest.verifiedDigest(),
                    rootManifest.mediaType(),
                    multiPlatformIndex,
                    arch,
                    os,
                    configDigest,
                    configMediaType,
                    layerDigests,
                    totalBytes,
                    archiveSha256
            );
        } catch (IOException ex) {
            throw new RegistryAccessException("OCI_STORAGE_ERROR", "Failed to assemble verified OCI image archive.", ex);
        } finally {
            deleteQuietly(stagingDir);
        }
    }

    public void validateRegistryTarget(ArtifactRegistryEntity registry) {
        if (registry == null || registry.getBaseUrl() == null || registry.getBaseUrl().isBlank()) {
            throw new RegistryAccessException("INVALID_REGISTRY", "Registry base URL is required.");
        }
        URI uri;
        try {
            uri = URI.create(registry.getBaseUrl().trim());
        } catch (Exception ex) {
            throw new RegistryAccessException("INVALID_REGISTRY_URL", "Malformed registry URL.");
        }
        String scheme = uri.getScheme() != null ? uri.getScheme().toLowerCase(Locale.ROOT) : "";
        boolean allowPrivate = registry.isAllowPrivateNetwork() && artifactProperties.allowPrivateNetworkRegistryForTesting();

        if (!"https".equals(scheme)) {
            if ("http".equals(scheme) && allowPrivate && !registry.isTlsVerify()) {
                // Explicitly permitted only for isolated local dev / test harness
            } else {
                throw new RegistryAccessException("INSECURE_REGISTRY_SCHEME", "HTTPS is strictly required for OCI registries.");
            }
        }
        if (uri.getRawUserInfo() != null && !uri.getRawUserInfo().isEmpty()) {
            throw new RegistryAccessException("CREDENTIALS_IN_URL_FORBIDDEN", "Embedded URL credentials are not permitted.");
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new RegistryAccessException("INVALID_REGISTRY_HOST", "Registry URL must include a valid host.");
        }

        try {
            InetAddress[] addresses = InetAddress.getAllByName(host);
            for (InetAddress addr : addresses) {
                if (isMetadataAddress(addr)) {
                    throw new RegistryAccessException("SSRF_METADATA_BLOCKED", "Cloud metadata endpoints are strictly forbidden.");
                }
                if (!allowPrivate && (addr.isAnyLocalAddress() || addr.isLoopbackAddress()
                        || addr.isLinkLocalAddress() || addr.isSiteLocalAddress() || addr.isMulticastAddress())) {
                    throw new RegistryAccessException("SSRF_PRIVATE_ADDRESS_BLOCKED",
                            "Registry host resolves to a restricted private or loopback address.");
                }
            }
        } catch (RegistryAccessException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new RegistryAccessException("REGISTRY_DNS_ERROR", "Unable to resolve registry host safely.", ex);
        }
    }

    private record ManifestFetch(
            byte[] rawBytes,
            JsonNode json,
            String verifiedDigest,
            String mediaType
    ) {}

    private ManifestFetch fetchAndVerifyManifest(
            HttpClient client,
            ArtifactRegistryEntity registry,
            String baseUrl,
            String repositoryName,
            String reference,
            String expectedDigest
    ) {
        URI uri = URI.create(baseUrl + "/v2/" + repositoryName + "/manifests/" + reference);
        HttpResponse<byte[]> resp = sendWithOptionalBearerAuth(
                client, registry, uri, HttpResponse.BodyHandlers.ofByteArray(), ACCEPT_MANIFEST_HEADERS);
        if (resp.statusCode() != 200) {
            throw new RegistryAccessException("MANIFEST_FETCH_FAILED",
                    "Registry returned HTTP " + resp.statusCode() + " fetching manifest for " + repositoryName + ":" + reference);
        }
        byte[] raw = resp.body();
        if (raw == null || raw.length == 0 || raw.length > artifactProperties.maxManifestBytes()) {
            throw new RegistryAccessException("MANIFEST_SIZE_INVALID", "Manifest payload missing or exceeded maximum size limit.");
        }
        String actualDigest = "sha256:" + sha256Hex(raw);
        String headerDigest = resp.headers().firstValue("Docker-Content-Digest").orElse(null);
        if (headerDigest != null && !headerDigest.isBlank() && !headerDigest.trim().equalsIgnoreCase(actualDigest)) {
            throw new RegistryAccessException("MANIFEST_DIGEST_MISMATCH",
                    "Registry Docker-Content-Digest header mismatch (expected " + actualDigest + ", got " + headerDigest + ").");
        }
        if (expectedDigest != null && !expectedDigest.equalsIgnoreCase(actualDigest)) {
            throw new RegistryAccessException("DIGEST_MISMATCH",
                    "Requested manifest digest " + expectedDigest + " does not match verified digest " + actualDigest + ".");
        }
        try {
            JsonNode json = objectMapper.readTree(raw);
            String mediaType = resp.headers().firstValue("Content-Type")
                    .map(s -> s.split(";")[0].trim())
                    .filter(s -> !s.isBlank())
                    .orElse(json.path("mediaType").asText("application/vnd.oci.image.manifest.v1+json"));
            return new ManifestFetch(raw, json, actualDigest, mediaType);
        } catch (IOException ex) {
            throw new RegistryAccessException("INVALID_MANIFEST_JSON", "Malformed container manifest JSON.", ex);
        }
    }

    private long downloadAndVerifyBlob(
            HttpClient client,
            ArtifactRegistryEntity registry,
            String baseUrl,
            String repositoryName,
            String expectedDigest,
            Path destination,
            long currentTotalBytes
    ) {
        URI uri = URI.create(baseUrl + "/v2/" + repositoryName + "/blobs/" + expectedDigest);
        HttpResponse<InputStream> resp = sendWithOptionalBearerAuth(
                client, registry, uri, HttpResponse.BodyHandlers.ofInputStream(), null);
        if (resp.statusCode() != 200) {
            throw new RegistryAccessException("BLOB_FETCH_FAILED",
                    "Registry returned HTTP " + resp.statusCode() + " fetching blob " + expectedDigest);
        }
        try (InputStream is = resp.body(); OutputStream os = Files.newOutputStream(destination)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[16384];
            long written = 0;
            int read;
            while ((read = is.read(buf)) != -1) {
                written += read;
                if (written > artifactProperties.maxBlobBytes()
                        || currentTotalBytes + written > artifactProperties.maxTotalArtifactBytes()) {
                    throw new RegistryAccessException("ARTIFACT_SIZE_LIMIT_EXCEEDED",
                            "Container image exceeded configured size limit.");
                }
                md.update(buf, 0, read);
                os.write(buf, 0, read);
            }
            String actualDigest = "sha256:" + HexFormat.of().formatHex(md.digest());
            if (!expectedDigest.equalsIgnoreCase(actualDigest)) {
                throw new RegistryAccessException("BLOB_DIGEST_MISMATCH",
                        "Layer/config blob digest mismatch: expected " + expectedDigest + ", got " + actualDigest);
            }
            return written;
        } catch (RegistryAccessException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new RegistryAccessException("BLOB_STREAM_ERROR", "Failed while streaming blob " + expectedDigest, ex);
        }
    }

    private <T> HttpResponse<T> sendWithOptionalBearerAuth(
            HttpClient client,
            ArtifactRegistryEntity registry,
            URI uri,
            HttpResponse.BodyHandler<T> handler
    ) {
        return sendWithOptionalBearerAuth(client, registry, uri, handler, null);
    }

    private <T> HttpResponse<T> sendWithOptionalBearerAuth(
            HttpClient client,
            ArtifactRegistryEntity registry,
            URI uri,
            HttpResponse.BodyHandler<T> handler,
            String acceptHeader
    ) {
        String initialAuth = resolveStaticAuthHeader(registry);
        HttpResponse<T> first = executeGet(client, uri, handler, acceptHeader, initialAuth);
        if (first.statusCode() != 401) {
            return first;
        }
        String challenge = first.headers().firstValue("WWW-Authenticate").orElse(null);
        if (challenge == null || !challenge.toLowerCase(Locale.ROOT).startsWith("bearer ")) {
            return first;
        }
        String bearerToken = exchangeBearerChallenge(client, registry, challenge, initialAuth);
        if (bearerToken == null || bearerToken.isBlank()) {
            return first;
        }
        return executeGet(client, uri, handler, acceptHeader, "Bearer " + bearerToken);
    }

    private <T> HttpResponse<T> executeGet(
            HttpClient client,
            URI uri,
            HttpResponse.BodyHandler<T> handler,
            String acceptHeader,
            String authorizationHeader
    ) {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(uri)
                .timeout(Duration.ofSeconds(artifactProperties.registryRequestTimeoutSeconds()))
                .GET();
        if (acceptHeader != null && !acceptHeader.isBlank()) {
            builder.header("Accept", acceptHeader);
        }
        if (authorizationHeader != null && !authorizationHeader.isBlank()) {
            builder.header("Authorization", authorizationHeader);
        }
        try {
            return client.send(builder.build(), handler);
        } catch (IOException | InterruptedException ex) {
            if (ex instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw new RegistryAccessException("REGISTRY_UNREACHABLE",
                    "Failed communicating with container registry: " + ex.getMessage(), ex);
        }
    }

    private String exchangeBearerChallenge(
            HttpClient client,
            ArtifactRegistryEntity registry,
            String challenge,
            String staticAuthHeader
    ) {
        Map<String, String> params = new LinkedHashMap<>();
        Matcher m = BEARER_PARAM.matcher(challenge);
        while (m.find()) {
            params.put(m.group(1).toLowerCase(Locale.ROOT), m.group(2));
        }
        String realm = params.get("realm");
        if (realm == null || realm.isBlank()) {
            return null;
        }
        StringBuilder tokenUrl = new StringBuilder(realm);
        boolean hasQuery = realm.contains("?");
        if (params.containsKey("service")) {
            tokenUrl.append(hasQuery ? '&' : '?').append("service=").append(urlEncode(params.get("service")));
            hasQuery = true;
        }
        if (params.containsKey("scope")) {
            tokenUrl.append(hasQuery ? '&' : '?').append("scope=").append(urlEncode(params.get("scope")));
        }
        try {
            HttpRequest.Builder req = HttpRequest.newBuilder()
                    .uri(URI.create(tokenUrl.toString()))
                    .timeout(Duration.ofSeconds(15))
                    .GET();
            if (staticAuthHeader != null && staticAuthHeader.startsWith("Basic ")) {
                req.header("Authorization", staticAuthHeader);
            }
            HttpResponse<String> resp = client.send(req.build(), HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() != 200) {
                return null;
            }
            JsonNode json = objectMapper.readTree(resp.body());
            String token = json.path("token").asText(null);
            if (token == null || token.isBlank()) {
                token = json.path("access_token").asText(null);
            }
            return token;
        } catch (Exception ex) {
            return null;
        }
    }

    private String resolveStaticAuthHeader(ArtifactRegistryEntity registry) {
        if (registry.getAuthMode() == RegistryAuthMode.ANONYMOUS || registry.getEncryptedSecret() == null) {
            return null;
        }
        String secret = cryptoService.decrypt(registry.getEncryptedSecret());
        if (registry.getAuthMode() == RegistryAuthMode.BEARER) {
            return "Bearer " + secret;
        }
        String username = registry.getEncryptedUsername() != null
                ? cryptoService.decrypt(registry.getEncryptedUsername())
                : "";
        String encoded = Base64.getEncoder().encodeToString((username + ":" + secret).getBytes(StandardCharsets.UTF_8));
        return "Basic " + encoded;
    }

    private HttpClient buildClient(ArtifactRegistryEntity registry) {
        HttpClient.Builder builder = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .followRedirects(HttpClient.Redirect.NORMAL);
        try {
            if (registry.getCaCertificatePem() != null && !registry.getCaCertificatePem().isBlank()) {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
                ks.load(null, null);
                try (ByteArrayInputStream bais = new ByteArrayInputStream(
                        registry.getCaCertificatePem().getBytes(StandardCharsets.UTF_8))) {
                    int idx = 0;
                    for (Certificate cert : cf.generateCertificates(bais)) {
                        ks.setCertificateEntry("ca-" + (idx++), cert);
                    }
                }
                TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                tmf.init(ks);
                SSLContext sslContext = SSLContext.getInstance("TLS");
                sslContext.init(null, tmf.getTrustManagers(), null);
                builder.sslContext(sslContext);
            } else if (!registry.isTlsVerify()
                    && registry.isAllowPrivateNetwork()
                    && artifactProperties.allowPrivateNetworkRegistryForTesting()) {
                TrustManager[] trustAll = new TrustManager[]{new X509TrustManager() {
                    public java.security.cert.X509Certificate[] getAcceptedIssuers() { return new java.security.cert.X509Certificate[0]; }
                    public void checkClientTrusted(java.security.cert.X509Certificate[] certs, String authType) {}
                    public void checkServerTrusted(java.security.cert.X509Certificate[] certs, String authType) {}
                }};
                SSLContext sc = SSLContext.getInstance("TLS");
                sc.init(null, trustAll, null);
                builder.sslContext(sc);
            }
        } catch (Exception ex) {
            throw new RegistryAccessException("REGISTRY_TLS_CONFIG_ERROR", "Invalid registry CA/TLS configuration.", ex);
        }
        return builder.build();
    }

    private String buildOciLayoutTar(
            Path outputArchiveTar,
            ManifestFetch manifest,
            String repoTag,
            String configDigest,
            List<String> layerDigests,
            Map<String, Path> blobs
    ) throws IOException {
        byte[] layoutJson = "{\"imageLayoutVersion\":\"1.0.0\"}\n".getBytes(StandardCharsets.UTF_8);

        ObjectNode indexRoot = objectMapper.createObjectNode();
        indexRoot.put("schemaVersion", 2);
        indexRoot.put("mediaType", "application/vnd.oci.image.index.v1+json");
        ArrayNode manifestsArr = indexRoot.putArray("manifests");
        ObjectNode desc = manifestsArr.addObject();
        desc.put("mediaType", manifest.mediaType());
        desc.put("digest", manifest.verifiedDigest());
        desc.put("size", manifest.rawBytes().length);
        byte[] indexJson = objectMapper.writeValueAsBytes(indexRoot);

        // Docker archive compatibility header so `trivy image --input /scan/image.tar` natively inspects layers
        ArrayNode dockerManifestArr = objectMapper.createArrayNode();
        ObjectNode dmEntry = dockerManifestArr.addObject();
        dmEntry.put("Config", "blobs/sha256/" + configDigest.substring("sha256:".length()));
        ArrayNode tags = dmEntry.putArray("RepoTags");
        tags.add(repoTag);
        ArrayNode layerPaths = dmEntry.putArray("Layers");
        for (String ld : layerDigests) {
            layerPaths.add("blobs/sha256/" + ld.substring("sha256:".length()));
        }
        byte[] dockerManifestJson = objectMapper.writeValueAsBytes(dockerManifestArr);

        try (OutputStream fos = Files.newOutputStream(outputArchiveTar);
             TarArchiveOutputStream tos = new TarArchiveOutputStream(fos)) {
            tos.setLongFileMode(TarArchiveOutputStream.LONGFILE_POSIX);
            writeTarBytes(tos, "manifest.json", dockerManifestJson);
            writeTarBytes(tos, "oci-layout", layoutJson);
            writeTarBytes(tos, "index.json", indexJson);
            for (Map.Entry<String, Path> entry : blobs.entrySet()) {
                String hex = entry.getKey().substring("sha256:".length());
                String tarPath = "blobs/sha256/" + hex;
                long size = Files.size(entry.getValue());
                TarArchiveEntry tae = new TarArchiveEntry(tarPath);
                tae.setSize(size);
                tos.putArchiveEntry(tae);
                try (InputStream is = Files.newInputStream(entry.getValue())) {
                    is.transferTo(tos);
                }
                tos.closeArchiveEntry();
            }
            tos.finish();
        }
        return computeFileSha256(outputArchiveTar);
    }

    private static void writeTarBytes(TarArchiveOutputStream tos, String name, byte[] data) throws IOException {
        TarArchiveEntry entry = new TarArchiveEntry(name);
        entry.setSize(data.length);
        tos.putArchiveEntry(entry);
        tos.write(data);
        tos.closeArchiveEntry();
    }

    private static JsonNode selectPlatformDescriptor(JsonNode indexJson) {
        JsonNode arr = indexJson.path("manifests");
        if (!arr.isArray()) {
            return null;
        }
        JsonNode fallback = null;
        for (JsonNode entry : arr) {
            String arch = entry.path("platform").path("architecture").asText("");
            String os = entry.path("platform").path("os").asText("");
            String attType = entry.path("annotations").path("vnd.docker.reference.type").asText("");
            if ("unknown".equalsIgnoreCase(arch) || "attestation-manifest".equalsIgnoreCase(attType)) {
                continue;
            }
            if ("linux".equalsIgnoreCase(os) && "amd64".equalsIgnoreCase(arch)) {
                return entry;
            }
            if (fallback == null) {
                fallback = entry;
            }
        }
        return fallback;
    }

    private static boolean isIndexMediaType(String mediaType, JsonNode json) {
        String lower = mediaType == null ? "" : mediaType.toLowerCase(Locale.ROOT);
        return lower.contains("index") || lower.contains("manifest.list") || json.has("manifests");
    }

    private static boolean isMetadataAddress(InetAddress addr) {
        if (addr instanceof Inet4Address) {
            String ip = addr.getHostAddress();
            return "169.254.169.254".equals(ip) || "100.100.100.200".equals(ip);
        }
        return "fd00:ec2::254".equalsIgnoreCase(addr.getHostAddress());
    }

    private static Path writeTempBytes(Path dir, String name, byte[] bytes) throws IOException {
        Path file = dir.resolve(name);
        Files.write(file, bytes);
        return file;
    }

    private static String computeFileSha256(Path file) throws IOException {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            try (InputStream is = Files.newInputStream(file)) {
                byte[] buf = new byte[16384];
                int n;
                while ((n = is.read(buf)) != -1) {
                    md.update(buf, 0, n);
                }
            }
            return HexFormat.of().formatHex(md.digest());
        } catch (Exception ex) {
            throw new IOException("SHA-256 error", ex);
        }
    }

    private static String sha256Hex(byte[] raw) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(raw));
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    private static String trimTrailingSlash(String url) {
        return url.replaceAll("/+$", "");
    }

    private static String urlEncode(String val) {
        return java.net.URLEncoder.encode(val, StandardCharsets.UTF_8);
    }

    private static void deleteQuietly(Path dir) {
        if (dir == null || !Files.exists(dir)) {
            return;
        }
        try (var walk = Files.walk(dir)) {
            walk.sorted((a, b) -> b.compareTo(a)).forEach(p -> {
                try { Files.deleteIfExists(p); } catch (IOException ignored) {}
            });
        } catch (IOException ignored) {
        }
    }
}
