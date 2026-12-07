package com.deployshield.config;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "deployshield.admission")
public record KubernetesAdmissionProperties(
        boolean enabled,
        long evaluationTimeoutMs,
        List<String> systemExemptNamespaces,
        boolean requireVerifiedSignatureInProd,
        boolean requireVerifiedProvenanceInProd
) {
    public KubernetesAdmissionProperties {
        if (evaluationTimeoutMs <= 0) {
            evaluationTimeoutMs = 800L;
        }
        if (systemExemptNamespaces == null || systemExemptNamespaces.isEmpty()) {
            systemExemptNamespaces = List.of("kube-system", "kube-public", "kube-node-lease", "local-path-storage");
        }
    }
}
