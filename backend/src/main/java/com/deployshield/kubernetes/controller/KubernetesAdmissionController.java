package com.deployshield.kubernetes.controller;

import com.deployshield.kubernetes.model.KubernetesClusterEntity;
import com.deployshield.kubernetes.service.KubernetesAdmissionService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * Real Kubernetes ValidatingAdmissionWebhook endpoint implementing admission.k8s.io/v1.
 */
@RestController
public class KubernetesAdmissionController {

    private final KubernetesAdmissionService admissionService;

    public KubernetesAdmissionController(KubernetesAdmissionService admissionService) {
        this.admissionService = admissionService;
    }

    @PostMapping("/internal/admission/v1/validate")
    public ObjectNode validateAdmission(
            @AuthenticationPrincipal KubernetesClusterEntity cluster,
            @RequestBody JsonNode admissionReviewRequest
    ) {
        return admissionService.review(cluster, admissionReviewRequest);
    }
}
