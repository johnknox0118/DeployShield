package com.deployshield.artifact.oci;

import com.deployshield.common.BadRequestException;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses and normalizes OCI container image references while separating mutable tags
 * from immutable SHA-256 manifest digests.
 */
public final class OciReferenceParser {

    private static final Pattern DIGEST_PATTERN = Pattern.compile("^sha256:([0-9a-f]{64})$");
    private static final Pattern REPO_NAME_PATTERN = Pattern.compile("^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$");
    private static final Pattern TAG_PATTERN = Pattern.compile("^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$");
    private static final Pattern HOST_PORT_PATTERN = Pattern.compile("^[a-z0-9.-]+(?::[0-9]{1,5})?$");

    private OciReferenceParser() {
    }

    public record ParsedOciRef(
            String registryHost,
            String repositoryName,
            String requestedTag,
            String explicitDigest,
            boolean digestPinned,
            String originalReference
    ) {
        public String referenceForPull() {
            return explicitDigest != null ? explicitDigest : (requestedTag != null ? requestedTag : "latest");
        }

        public String immutableRefOrNull(String verifiedDigest) {
            if (verifiedDigest == null || verifiedDigest.isBlank()) {
                return null;
            }
            return registryHost + "/" + repositoryName + "@" + verifiedDigest;
        }
    }

    public static ParsedOciRef parse(String rawRef) {
        if (rawRef == null || rawRef.isBlank()) {
            throw new BadRequestException("INVALID_IMAGE_REF", "Container image reference is required.");
        }
        String trimmed = rawRef.trim();
        if (trimmed.chars().anyMatch(Character::isWhitespace) || trimmed.contains("://") || trimmed.contains("\\")) {
            throw new BadRequestException("INVALID_IMAGE_REF", "Malformed container image reference.");
        }

        String digest = null;
        String withoutDigest = trimmed;
        int atIdx = trimmed.indexOf('@');
        if (atIdx >= 0) {
            withoutDigest = trimmed.substring(0, atIdx);
            digest = trimmed.substring(atIdx + 1).toLowerCase(Locale.ROOT);
            Matcher dm = DIGEST_PATTERN.matcher(digest);
            if (!dm.matches()) {
                throw new BadRequestException("INVALID_IMAGE_DIGEST", "Image digest must use strict sha256:<64-hex> format.");
            }
        }

        String tag = null;
        int lastSlash = withoutDigest.lastIndexOf('/');
        int colonAfterSlash = withoutDigest.indexOf(':', Math.max(0, lastSlash));
        String namePart = withoutDigest;
        if (colonAfterSlash >= 0) {
            tag = withoutDigest.substring(colonAfterSlash + 1);
            namePart = withoutDigest.substring(0, colonAfterSlash);
            if (!TAG_PATTERN.matcher(tag).matches()) {
                throw new BadRequestException("INVALID_IMAGE_TAG", "Container image tag contains invalid characters.");
            }
        }

        String registryHost = "registry-1.docker.io";
        String repositoryName = namePart;
        int firstSlash = namePart.indexOf('/');
        if (firstSlash >= 0) {
            String candidateHost = namePart.substring(0, firstSlash).toLowerCase(Locale.ROOT);
            if (candidateHost.contains(".") || candidateHost.contains(":") || "localhost".equals(candidateHost)) {
                registryHost = "docker.io".equals(candidateHost) ? "registry-1.docker.io" : candidateHost;
                repositoryName = namePart.substring(firstSlash + 1);
            }
        }
        repositoryName = repositoryName.toLowerCase(Locale.ROOT);
        if ("registry-1.docker.io".equals(registryHost) && !repositoryName.contains("/")) {
            repositoryName = "library/" + repositoryName;
        }

        if (!HOST_PORT_PATTERN.matcher(registryHost).matches()) {
            throw new BadRequestException("INVALID_REGISTRY_HOST", "Invalid container registry host: " + registryHost);
        }
        if (!REPO_NAME_PATTERN.matcher(repositoryName).matches()) {
            throw new BadRequestException("INVALID_REPOSITORY_NAME", "Invalid container repository path: " + repositoryName);
        }
        if (digest == null && tag == null) {
            tag = "latest";
        }
        return new ParsedOciRef(registryHost, repositoryName, tag, digest, digest != null, trimmed);
    }
}
