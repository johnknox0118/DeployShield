package com.deployshield.graph;

public enum GraphEdgeType {
    CONTAINS(false),
    DECLARES(true),
    DEPENDS_ON(true),
    ASSOCIATED_WITH(true),
    HAS_FINDING(true),
    AFFECTED_BY(true),
    EXPOSES_SERVICE(true),
    ROUTES_TO(true),
    HAS_PRIVILEGE_CONTEXT(true),
    MOUNTS_RESOURCE(true),
    DECLARES_CONTROL(false),
    POTENTIALLY_MITIGATES(false),
    HAS_ASSET_CONTEXT(false),
    POTENTIALLY_REACHABLE(true),
    AMBIGUOUS_ASSOCIATION(true);

    private final boolean defaultTraversable;

    GraphEdgeType(boolean defaultTraversable) {
        this.defaultTraversable = defaultTraversable;
    }

    public boolean isDefaultTraversable() {
        return defaultTraversable;
    }
}
