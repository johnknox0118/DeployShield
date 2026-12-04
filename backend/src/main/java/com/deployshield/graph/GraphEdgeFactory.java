package com.deployshield.graph;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Produces deduplicated directed graph edges with explicit provenance, certainty, and traversal rules.
 */
public final class GraphEdgeFactory {

    public static final String GRAPH_ALGORITHM_VERSION = "srg-v1.0";

    private final UUID snapshotId;
    private final UUID organizationId;
    private final UUID projectId;
    private final Map<String, SecurityGraphEdgeEntity> edgesByCanonical = new LinkedHashMap<>();

    public GraphEdgeFactory(UUID snapshotId, UUID organizationId, UUID projectId) {
        this.snapshotId = snapshotId;
        this.organizationId = organizationId;
        this.projectId = projectId;
    }

    public SecurityGraphEdgeEntity addEdge(
            SecurityGraphNodeEntity source,
            SecurityGraphNodeEntity target,
            GraphEdgeType type,
            String evidenceReference,
            String certainty,
            Instant timestamp,
            String derivationMethod,
            String explanation
    ) {
        return addEdge(source, target, type, type.isDefaultTraversable(), evidenceReference, certainty, timestamp, derivationMethod, explanation);
    }

    public SecurityGraphEdgeEntity addEdge(
            SecurityGraphNodeEntity source,
            SecurityGraphNodeEntity target,
            GraphEdgeType type,
            boolean traversable,
            String evidenceReference,
            String certainty,
            Instant timestamp,
            String derivationMethod,
            String explanation
    ) {
        if (source == null || target == null || source.getId().equals(target.getId())) {
            return null;
        }
        String canonical = canonicalHash(source.getStableKey() + "->" + type.name() + "->" + target.getStableKey());
        SecurityGraphEdgeEntity existing = edgesByCanonical.get(canonical);
        if (existing != null) {
            return existing;
        }
        SecurityGraphEdgeEntity edge = new SecurityGraphEdgeEntity(
                snapshotId,
                organizationId,
                projectId,
                source.getId(),
                target.getId(),
                type,
                traversable,
                truncate(evidenceReference, 500),
                normalizeCertainty(certainty),
                timestamp != null ? timestamp : Instant.now(),
                truncate(derivationMethod, 60),
                GRAPH_ALGORITHM_VERSION,
                explanation,
                canonical
        );
        edge.setId(UUID.randomUUID());
        edgesByCanonical.put(canonical, edge);
        return edge;
    }

    public Map<String, SecurityGraphEdgeEntity> getEdgesByCanonical() {
        return edgesByCanonical;
    }

    private static String normalizeCertainty(String c) {
        if (c == null) return "UNKNOWN";
        return switch (c.trim().toUpperCase()) {
            case "CONFIRMED", "POTENTIAL", "INFERRED_DEFAULT", "AMBIGUOUS", "UNKNOWN" -> c.trim().toUpperCase();
            default -> "UNKNOWN";
        };
    }

    private static String canonicalHash(String input) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest).substring(0, 48);
        } catch (Exception ex) {
            return Integer.toHexString(input.hashCode());
        }
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max - 3) + "...";
    }
}
