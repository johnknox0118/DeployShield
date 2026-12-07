package com.deployshield.notification;

import com.deployshield.auth.DeployShieldPrincipal;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/notifications")
public class NotificationController {

    private final NotificationService notificationService;

    public NotificationController(NotificationService notificationService) {
        this.notificationService = notificationService;
    }

    @GetMapping
    public List<NotificationDto> list(@AuthenticationPrincipal DeployShieldPrincipal principal) {
        return notificationService.listForUser(principal);
    }

    @PatchMapping("/{notificationId}/read")
    public NotificationDto markRead(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID notificationId
    ) {
        return notificationService.markRead(principal, notificationId);
    }

    @PostMapping("/read-all")
    public Map<String, Object> markAllRead(@AuthenticationPrincipal DeployShieldPrincipal principal) {
        int updated = notificationService.markAllRead(principal);
        return Map.of("markedRead", updated);
    }
}
