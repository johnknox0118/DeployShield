package com.deployshield.notification;

import com.deployshield.finding.Severity;

public record NotificationDto(
        String id,
        String type,
        Severity severity,
        String projectId,
        String message,
        boolean read,
        String at
) {
    public static NotificationDto from(NotificationEntity entity) {
        return new NotificationDto(
                entity.getId().toString(),
                entity.getType(),
                entity.getSeverity(),
                entity.getProject().getId().toString(),
                entity.getMessage(),
                entity.isRead(),
                entity.getNotifiedAt().toString()
        );
    }
}
