package com.deployshield.risk;

public enum RiskFactorKey {
    VULNERABILITY_SEVERITY("Vulnerability Severity"),
    EPSS_PROBABILITY("EPSS Exploitation Probability"),
    KEV_EVIDENCE("Known Exploitation Evidence (KEV)"),
    DEPLOYMENT_EXPOSURE("Deployment Exposure"),
    CONTAINER_PRIVILEGE("Container Privilege Level"),
    DEPENDENCY_CONTEXT("Dependency Context"),
    ASSET_CRITICALITY("Asset Criticality"),
    SECURITY_CONTROL_WEAKNESS("Security Control Weakness");

    private final String label;

    RiskFactorKey(String label) {
        this.label = label;
    }

    public String getLabel() {
        return label;
    }
}
