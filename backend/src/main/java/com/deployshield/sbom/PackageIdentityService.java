package com.deployshield.sbom;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Normalizes software package identities across Maven, npm, PyPI, Go, NuGet, and OS ecosystems
 * using Package URLs (PURL) when present and preserving ecosystem boundaries strictly.
 */
@Service
public class PackageIdentityService {

    public record ParsedCoordinate(
            String canonicalKey,
            String purl,
            String ecosystem,
            String namespaceName,
            String packageName,
            String packageVersion,
            String confidence
    ) {
    }

    private final PackageIdentityRepository identityRepository;

    public PackageIdentityService(PackageIdentityRepository identityRepository) {
        this.identityRepository = identityRepository;
    }

    public ParsedCoordinate normalize(String rawPurl, String fallbackEcosystem, String groupName, String name, String version) {
        String cleanVer = (version == null || version.isBlank()) ? "unknown" : version.trim();

        if (rawPurl != null && rawPurl.startsWith("pkg:")) {
            ParsedCoordinate parsed = parsePurl(rawPurl.trim(), cleanVer);
            if (parsed != null) {
                return parsed;
            }
        }

        String eco = normalizeEcosystem(fallbackEcosystem);
        String ns = (groupName != null && !groupName.isBlank()) ? groupName.trim() : null;
        String cleanName = normalizePackageName(eco, ns, name != null ? name.trim() : "unknown");
        String confidence = ("unknown".equals(cleanVer) || "library".equals(eco) || "unknown".equals(eco))
                ? "INCOMPLETE"
                : "EXACT_COORDINATE";
        String canonicalKey = eco + "|" + (ns != null ? ns.toLowerCase(Locale.ROOT) : "-")
                + "|" + cleanName + "|" + cleanVer;
        return new ParsedCoordinate(canonicalKey, null, eco, ns, cleanName, cleanVer, confidence);
    }

    @Transactional
    public PackageIdentityEntity resolveOrCreate(ParsedCoordinate coord) {
        return identityRepository.findByCanonicalKey(coord.canonicalKey())
                .orElseGet(() -> identityRepository.save(new PackageIdentityEntity(
                        truncate(coord.canonicalKey(), 512),
                        truncate(coord.purl(), 512),
                        truncate(coord.ecosystem(), 64),
                        truncate(coord.namespaceName(), 180),
                        truncate(coord.packageName(), 255),
                        truncate(coord.packageVersion(), 120),
                        null,
                        coord.confidence()
                )));
    }

    public static String extractEcosystemFromPurl(String purl) {
        if (purl == null || !purl.startsWith("pkg:")) {
            return null;
        }
        int slash = purl.indexOf('/', 4);
        if (slash <= 4) {
            return null;
        }
        return normalizeEcosystem(purl.substring(4, slash));
    }

    public static ParsedCoordinate parsePurl(String purl, String fallbackVersion) {
        if (purl == null || !purl.startsWith("pkg:")) {
            return null;
        }
        String withoutScheme = purl.substring(4);
        int fragIdx = withoutScheme.indexOf('#');
        if (fragIdx >= 0) withoutScheme = withoutScheme.substring(0, fragIdx);
        int qIdx = withoutScheme.indexOf('?');
        String qualifiers = null;
        if (qIdx >= 0) {
            qualifiers = withoutScheme.substring(qIdx + 1);
            withoutScheme = withoutScheme.substring(0, qIdx);
        }

        int firstSlash = withoutScheme.indexOf('/');
        if (firstSlash <= 0) {
            return null;
        }
        String type = normalizeEcosystem(withoutScheme.substring(0, firstSlash));
        String rest = withoutScheme.substring(firstSlash + 1);

        String version = fallbackVersion;
        int atIdx = rest.lastIndexOf('@');
        if (atIdx >= 0) {
            String v = decode(rest.substring(atIdx + 1)).trim();
            if (!v.isBlank()) {
                version = v;
            }
            rest = rest.substring(0, atIdx);
        }

        String namespace = null;
        String pkgName;
        int lastSlash = rest.lastIndexOf('/');
        if (lastSlash >= 0) {
            namespace = decode(rest.substring(0, lastSlash));
            pkgName = decode(rest.substring(lastSlash + 1));
        } else {
            pkgName = decode(rest);
        }

        if ("maven".equals(type) && namespace != null && !namespace.isBlank() && !pkgName.contains(":")) {
            // Canonical Maven display & lookup preserves groupId:artifactId as well as separate namespace
        }
        String canonicalPurl = "pkg:" + type + "/"
                + (namespace != null && !namespace.isBlank() ? namespace + "/" : "")
                + pkgName
                + ("unknown".equals(version) ? "" : "@" + version)
                + (qualifiers != null && !qualifiers.isBlank() ? "?" + qualifiers : "");

        String normPkg = normalizePackageName(type, namespace, pkgName);
        String canonicalKey = "pkg:" + type + "|"
                + (namespace != null ? namespace.toLowerCase(Locale.ROOT) : "-")
                + "|" + normPkg + "|" + version;
        String conf = "unknown".equals(version) ? "INCOMPLETE" : "EXACT_PURL";
        return new ParsedCoordinate(canonicalKey, canonicalPurl, type, namespace, pkgName, version, conf);
    }

    public static String normalizeEcosystem(String raw) {
        if (raw == null || raw.isBlank()) return "unknown";
        String lower = raw.trim().toLowerCase(Locale.ROOT);
        return switch (lower) {
            case "go", "golang" -> "golang";
            case "pip", "pypi", "python" -> "pypi";
            case "npm", "nodejs" -> "npm";
            case "maven", "gradle", "java" -> "maven";
            case "nuget", "dotnet" -> "nuget";
            case "apk", "alpine" -> "apk";
            case "deb", "debian", "ubuntu" -> "deb";
            default -> lower;
        };
    }

    public static String normalizePackageName(String ecosystem, String namespace, String rawName) {
        if (rawName == null) return "unknown";
        String n = rawName.trim();
        if ("pypi".equals(ecosystem)) {
            return n.toLowerCase(Locale.ROOT).replace('_', '-').replace('.', '-');
        }
        if ("maven".equals(ecosystem) && namespace != null && !namespace.isBlank() && !n.contains(":")) {
            return (namespace.trim() + ":" + n).toLowerCase(Locale.ROOT);
        }
        if ("npm".equals(ecosystem) && namespace != null && !namespace.isBlank() && !n.startsWith("@")) {
            return (namespace.trim() + "/" + n).toLowerCase(Locale.ROOT);
        }
        return n.toLowerCase(Locale.ROOT);
    }

    private static String decode(String s) {
        try {
            return URLDecoder.decode(s, StandardCharsets.UTF_8);
        } catch (Exception ex) {
            return s;
        }
    }

    private static String truncate(String val, int max) {
        if (val == null) return null;
        return val.length() <= max ? val : val.substring(0, max);
    }
}
