package com.deployshield.notification;

import com.deployshield.common.BaseEntity;
import com.deployshield.finding.Severity;
import com.deployshield.project.Project;
import com.deployshield.user.User;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import java.time.Instant;

@Entity
@Table(name = "notifications")
public class NotificationEntity extends BaseEntity {

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "recipient_user_id", nullable = false)
    private User recipientUser;

    @Column(name = "type", nullable = false, length = 64)
    private String type;

    @Enumerated(EnumType.STRING)
    @Column(name = "severity", nullable = false, length = 16)
    private Severity severity;

    @Column(name = "message", nullable = false, columnDefinition = "TEXT")
    private String message;

    @Column(name = "is_read", nullable = false)
    private boolean read;

    @Column(name = "notified_at", nullable = false)
    private Instant notifiedAt;

    protected NotificationEntity() {
    }

    public NotificationEntity(
            Project project,
            User recipientUser,
            String type,
            Severity severity,
            String message,
            Instant notifiedAt
    ) {
        this.project = project;
        this.recipientUser = recipientUser;
        this.type = type;
        this.severity = severity;
        this.message = message;
        this.read = false;
        this.notifiedAt = notifiedAt != null ? notifiedAt : Instant.now();
    }

    public Project getProject() { return project; }
    public User getRecipientUser() { return recipientUser; }
    public String getType() { return type; }
    public Severity getSeverity() { return severity; }
    public String getMessage() { return message; }
    public boolean isRead() { return read; }
    public void setRead(boolean read) { this.read = read; }
    public Instant getNotifiedAt() { return notifiedAt; }
}
