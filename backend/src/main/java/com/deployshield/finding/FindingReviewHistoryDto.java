package com.deployshield.finding;

import com.fasterxml.jackson.annotation.JsonInclude;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record FindingReviewHistoryDto(
        String id,
        String findingId,
        String reviewerEmail,
        String fromStatus,
        String toStatus,
        String justification,
        String scope,
        String expiresAt,
        String reviewedAt
) {
    public static FindingReviewHistoryDto from(FindingReviewHistoryEntity e) {
        return new FindingReviewHistoryDto(
                e.getId().toString(),
                e.getFindingId().toString(),
                e.getReviewerEmail(),
                e.getFromStatus(),
                e.getToStatus(),
                e.getJustification(),
                e.getScope(),
                e.getExpiresAt() != null ? e.getExpiresAt().toString() : null,
                e.getReviewedAt().toString()
        );
    }
}
