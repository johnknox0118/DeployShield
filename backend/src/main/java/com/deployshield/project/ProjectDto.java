package com.deployshield.project;

import com.deployshield.common.Environment;
import com.deployshield.deployment.GateResult;
import com.fasterxml.jackson.annotation.JsonInclude;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record ProjectDto(
        String id,
        String name,
        String description,
        Environment environment,
        RepoType repoType,
        String technology,
        String latestScan,
        int riskScore,
        int critical,
        int high,
        int medium,
        int low,
        GateResult gate,
        String updatedAt,
        ProjectStatus status,
        long sourceCount
) {
}
