package com.deployshield.graph;

public enum GraphNodeType {
    PROJECT("Project"),
    SOURCE_REVISION("Source Revision"),
    DEPLOYMENT_WORKLOAD("Deployment Workload"),
    CONTAINER("Container"),
    CONTAINER_IMAGE("Container Image"),
    SERVICE("Service"),
    INGRESS("Ingress"),
    NETWORK_BOUNDARY("Network Boundary"),
    SOFTWARE_COMPONENT("Software Component"),
    VULNERABILITY("Vulnerability"),
    CONFIGURATION_FINDING("Configuration Finding"),
    SECRET_FINDING("Secret Finding"),
    SECURITY_CONTROL("Security Control"),
    PRIVILEGE_CONTEXT("Privilege Context"),
    HOST_RESOURCE("Host Resource"),
    ASSET_CONTEXT("Asset Context"),
    POTENTIAL_EXPOSURE("Potential Exposure"),
    UNKNOWN_CONTEXT("Unknown Context");

    private final String displayName;

    GraphNodeType(String displayName) {
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }
}
