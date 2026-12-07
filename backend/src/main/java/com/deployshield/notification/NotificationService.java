package com.deployshield.notification;

import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.finding.Severity;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Manages persisted user security and CI/CD enforcement notifications.
 */
@Service
public class NotificationService {

    private final NotificationRepository notificationRepository;
    private final ProjectRepository projectRepository;
    private final UserRepository userRepository;

    public NotificationService(
            NotificationRepository notificationRepository,
            ProjectRepository projectRepository,
            UserRepository userRepository
    ) {
        this.notificationRepository = notificationRepository;
        this.projectRepository = projectRepository;
        this.userRepository = userRepository;
    }

    @Transactional(readOnly = true)
    public List<NotificationDto> listForUser(DeployShieldPrincipal principal) {
        return notificationRepository.findAllByRecipientUserIdOrderByNotifiedAtDesc(principal.getUserId())
                .stream()
                .map(NotificationDto::from)
                .toList();
    }

    @Transactional
    public NotificationDto markRead(DeployShieldPrincipal principal, UUID notificationId) {
        NotificationEntity entity = notificationRepository
                .findByIdAndRecipientUserId(notificationId, principal.getUserId())
                .orElseThrow(() -> new ResourceNotFoundException("Notification not found."));
        if (!entity.isRead()) {
            entity.setRead(true);
            entity = notificationRepository.saveAndFlush(entity);
        }
        return NotificationDto.from(entity);
    }

    @Transactional
    public int markAllRead(DeployShieldPrincipal principal) {
        List<NotificationEntity> unread = notificationRepository
                .findAllByRecipientUserIdAndReadFalseOrderByNotifiedAtDesc(principal.getUserId());
        for (NotificationEntity entity : unread) {
            entity.setRead(true);
        }
        notificationRepository.saveAll(unread);
        return unread.size();
    }

    /**
     * Emits a persistent notification to active organization security stakeholders
     * (Administrators, Security Analysts, Reviewers, plus optional project creator).
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void notifyProjectStakeholders(
            UUID organizationId,
            UUID projectId,
            String type,
            Severity severity,
            String message
    ) {
        Project project = projectRepository.findByIdAndOrganizationId(projectId, organizationId).orElse(null);
        if (project == null) {
            return;
        }
        String safeType = truncate(type, 64);
        String safeMsg = message == null ? "-" : message;
        Instant now = Instant.now();

        List<User> orgUsers = userRepository.findAllByOrganizationIdOrderByCreatedAtAsc(organizationId);
        for (User user : orgUsers) {
            if (!user.isActive()) {
                continue;
            }
            boolean stakeholder = user.getRole() == Role.ADMINISTRATOR
                    || user.getRole() == Role.SECURITY_ANALYST
                    || user.getRole() == Role.REVIEWER
                    || (project.getCreatedBy() != null && project.getCreatedBy().getId().equals(user.getId()));
            if (stakeholder) {
                notificationRepository.save(new NotificationEntity(
                        project,
                        user,
                        safeType,
                        severity != null ? severity : Severity.INFO,
                        safeMsg,
                        now
                ));
            }
        }
    }

    private static String truncate(String val, int maxLen) {
        if (val == null || val.isBlank()) {
            return "CI/CD Event";
        }
        return val.length() <= maxLen ? val : val.substring(0, maxLen);
    }
}
