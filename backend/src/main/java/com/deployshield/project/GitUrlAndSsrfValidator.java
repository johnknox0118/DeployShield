package com.deployshield.project;

import com.deployshield.common.BadRequestException;
import com.deployshield.config.GitIngestionProperties;
import java.net.IDN;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.springframework.stereotype.Component;

@Component
public class GitUrlAndSsrfValidator {

    private static final Pattern SAFE_REPO_PATH = Pattern.compile("^/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+(?:\\.git)?/?$");
    private static final Pattern IPV4_LITERAL = Pattern.compile("^\\d{1,3}(?:\\.\\d{1,3}){3}$");

    private final GitIngestionProperties properties;

    public GitUrlAndSsrfValidator(GitIngestionProperties properties) {
        this.properties = properties;
    }

    public String validateAndNormalizeUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new BadRequestException("INVALID_REPOSITORY_URL", "Repository URL is required.");
        }
        String trimmed = rawUrl.trim();
        if (trimmed.chars().anyMatch(Character::isWhitespace)) {
            throw new BadRequestException("INVALID_REPOSITORY_URL", "Repository URL must not contain whitespace.");
        }

        URI uri;
        try {
            uri = new URI(trimmed);
        } catch (URISyntaxException ex) {
            throw new BadRequestException("INVALID_REPOSITORY_URL", "Malformed repository URL.");
        }

        if (!"https".equalsIgnoreCase(uri.getScheme())) {
            throw new BadRequestException("UNSUPPORTED_REPOSITORY_SCHEME", "Only https:// public repository URLs are permitted.");
        }
        if (uri.getRawUserInfo() != null && !uri.getRawUserInfo().isEmpty()) {
            throw new BadRequestException("CREDENTIALS_IN_URL_FORBIDDEN", "Embedded credentials in repository URLs are not permitted.");
        }
        if (uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new BadRequestException("INVALID_REPOSITORY_URL", "Query strings and fragments are not permitted in repository URLs.");
        }
        int port = uri.getPort();
        if (port != -1 && port != 443) {
            throw new BadRequestException("UNSUPPORTED_PORT", "Only standard HTTPS port 443 is permitted.");
        }

        String host = normalizeAndVerifyAllowedHost(uri.getHost());
        String path = uri.getRawPath();
        if (path == null || !SAFE_REPO_PATH.matcher(path).matches() || path.contains("..")) {
            throw new BadRequestException(
                    "INVALID_REPOSITORY_PATH",
                    "Repository URL must point to a valid public owner/repository path (e.g. https://github.com/org/repo)."
            );
        }

        while (path.endsWith("/")) {
            path = path.substring(0, path.length() - 1);
        }

        return "https://" + host + path;
    }

    public String normalizeAndVerifyAllowedHost(String rawHost) {
        if (rawHost == null || rawHost.isBlank()) {
            throw new BadRequestException("INVALID_REPOSITORY_URL", "Repository host is missing.");
        }
        if (rawHost.startsWith("[") || rawHost.endsWith("]") || IPV4_LITERAL.matcher(rawHost).matches()) {
            throw new BadRequestException("IP_LITERAL_FORBIDDEN", "Direct IP addresses are not permitted for repository imports.");
        }

        String asciiHost;
        try {
            asciiHost = IDN.toASCII(rawHost, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException ex) {
            throw new BadRequestException("INVALID_REPOSITORY_URL", "Repository hostname is invalid.");
        }

        if ("localhost".equals(asciiHost) || asciiHost.endsWith(".localhost") || asciiHost.endsWith(".local")) {
            throw new BadRequestException("SSRF_HOST_BLOCKED", "Local or internal hostnames are forbidden.");
        }

        Set<String> allowlist = properties.allowedHosts().stream()
                .map(h -> h.trim().toLowerCase(Locale.ROOT))
                .collect(Collectors.toSet());

        if (!allowlist.contains(asciiHost)) {
            throw new BadRequestException(
                    "UNAPPROVED_GIT_HOST",
                    "Repository host is not in the approved provider allowlist."
            );
        }
        return asciiHost;
    }

    public void validateRedirectTarget(String locationUrl) {
        if (locationUrl == null || locationUrl.isBlank()) {
            throw new BadRequestException("INVALID_REDIRECT", "Redirect target is empty.");
        }
        URI uri;
        try {
            uri = new URI(locationUrl.trim());
        } catch (URISyntaxException ex) {
            throw new BadRequestException("INVALID_REDIRECT", "Malformed redirect target.");
        }
        if (!"https".equalsIgnoreCase(uri.getScheme())) {
            throw new BadRequestException("UNSAFE_REDIRECT", "Redirect to non-HTTPS destination rejected.");
        }
        if (uri.getRawUserInfo() != null && !uri.getRawUserInfo().isEmpty()) {
            throw new BadRequestException("UNSAFE_REDIRECT", "Redirect containing credentials rejected.");
        }
        int port = uri.getPort();
        if (port != -1 && port != 443) {
            throw new BadRequestException("UNSAFE_REDIRECT", "Redirect to non-443 port rejected.");
        }
        String host = normalizeAndVerifyAllowedHost(uri.getHost());
        resolveAndValidatePublicAddresses(host);
    }

    public List<InetAddress> resolveAndValidatePublicAddresses(String host) {
        InetAddress[] resolved;
        try {
            resolved = InetAddress.getAllByName(host);
        } catch (UnknownHostException ex) {
            throw new BadRequestException("GIT_HOST_UNREACHABLE", "Unable to resolve approved repository host.");
        }
        if (resolved.length == 0) {
            throw new BadRequestException("GIT_HOST_UNREACHABLE", "Repository host resolved to no addresses.");
        }
        for (InetAddress addr : resolved) {
            if (isDisallowedAddress(addr)) {
                throw new BadRequestException(
                        "SSRF_ADDRESS_BLOCKED",
                        "Repository host resolved to a disallowed or non-public network address."
                );
            }
        }
        return Arrays.asList(resolved);
    }

    public static boolean isDisallowedAddress(InetAddress addr) {
        if (addr == null
                || addr.isAnyLocalAddress()
                || addr.isLoopbackAddress()
                || addr.isLinkLocalAddress()
                || addr.isSiteLocalAddress()
                || addr.isMulticastAddress()) {
            return true;
        }

        if (addr instanceof Inet4Address) {
            return isDisallowedIpv4Bytes(addr.getAddress());
        }
        if (addr instanceof Inet6Address inet6) {
            byte[] bytes = inet6.getAddress();
            // IPv4-mapped IPv6 ::ffff:a.b.c.d
            if (isIpv4MappedIpv6(bytes)) {
                byte[] v4 = new byte[4];
                System.arraycopy(bytes, 12, v4, 0, 4);
                return isDisallowedIpv4Bytes(v4);
            }
            int firstByte = bytes[0] & 0xFF;
            int secondByte = bytes[1] & 0xFF;
            // fc00::/7 Unique Local Address
            if ((firstByte & 0xFE) == 0xFC) {
                return true;
            }
            // fe80::/10 link-local
            if (firstByte == 0xFE && (secondByte & 0xC0) == 0x80) {
                return true;
            }
            // ff00::/8 multicast
            if (firstByte == 0xFF) {
                return true;
            }
            // 2001:db8::/32 documentation
            if (firstByte == 0x20 && secondByte == 0x01 && (bytes[2] & 0xFF) == 0x0D && (bytes[3] & 0xFF) == 0xB8) {
                return true;
            }
            // 64:ff9b::/96 or 64:ff9b:1::/48 NAT64
            if (firstByte == 0x00 && secondByte == 0x64 && (bytes[2] & 0xFF) == 0xFF && (bytes[3] & 0xFF) == 0x9B) {
                return true;
            }
            // 100::/64 discard prefix
            if (firstByte == 0x01 && secondByte == 0x00 && isAllZero(bytes, 2, 8)) {
                return true;
            }
            return isAllZero(bytes, 0, 16);
        }
        return true;
    }

    private static boolean isDisallowedIpv4Bytes(byte[] b) {
        if (b == null || b.length != 4) {
            return true;
        }
        int b0 = b[0] & 0xFF;
        int b1 = b[1] & 0xFF;
        int b2 = b[2] & 0xFF;

        if (b0 == 0 || b0 == 10 || b0 == 127) {
            return true;
        }
        // 100.64.0.0/10 CGNAT
        if (b0 == 100 && (b1 & 0xC0) == 64) {
            return true;
        }
        // 169.254.0.0/16 link-local / cloud metadata
        if (b0 == 169 && b1 == 254) {
            return true;
        }
        // 172.16.0.0/12 private
        if (b0 == 172 && (b1 & 0xF0) == 16) {
            return true;
        }
        // 192.0.0.0/24, 192.0.2.0/24 (TEST-NET-1), 192.88.99.0/24 (6to4)
        if (b0 == 192 && b1 == 0 && (b2 == 0 || b2 == 2)) {
            return true;
        }
        if (b0 == 192 && b1 == 88 && b2 == 99) {
            return true;
        }
        // 192.168.0.0/16 private
        if (b0 == 192 && b1 == 168) {
            return true;
        }
        // 198.18.0.0/15 benchmark
        if (b0 == 198 && (b1 == 18 || b1 == 19)) {
            return true;
        }
        // 198.51.100.0/24 (TEST-NET-2), 203.0.113.0/24 (TEST-NET-3)
        if ((b0 == 198 && b1 == 51 && b2 == 100) || (b0 == 203 && b1 == 0 && b2 == 113)) {
            return true;
        }
        // 224.0.0.0/4 multicast and 240.0.0.0/4 reserved/broadcast
        return b0 >= 224;
    }

    private static boolean isIpv4MappedIpv6(byte[] bytes) {
        if (bytes.length != 16) {
            return false;
        }
        for (int i = 0; i < 10; i++) {
            if (bytes[i] != 0) {
                return false;
            }
        }
        return (bytes[10] & 0xFF) == 0xFF && (bytes[11] & 0xFF) == 0xFF;
    }

    private static boolean isAllZero(byte[] bytes, int from, int to) {
        for (int i = from; i < to; i++) {
            if (bytes[i] != 0) {
                return false;
            }
        }
        return true;
    }
}
