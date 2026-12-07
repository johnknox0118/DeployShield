package com.deployshield.notification;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface NotificationRepository extends JpaRepository<NotificationEntity, UUID> {
    List<NotificationEntity> findAllByRecipientUserIdOrderByNotifiedAtDesc(UUID recipientUserId);

    List<NotificationEntity> findAllByRecipientUserIdAndReadFalseOrderByNotifiedAtDesc(UUID recipientUserId);

    Optional<NotificationEntity> findByIdAndRecipientUserId(UUID id, UUID recipientUserId);
}
