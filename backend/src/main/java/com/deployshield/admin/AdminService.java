package com.deployshield.admin;

import com.deployshield.audit.AuditEvent;
import com.deployshield.audit.AuditEventRepository;
import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ConflictException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.project.ProjectService;
import com.deployshield.scanner.ScannerHealthService;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class AdminService {

    private final UserRepository userRepository;
    private final AuditEventRepository auditEventRepository;
    private final ScannerHealthService scannerHealthService;
    private final AuditService auditService;
    private final TransactionTemplate transactionTemplate;

    public AdminService(
            UserRepository userRepository,
            AuditEventRepository auditEventRepository,
            ScannerHealthService scannerHealthService,
            AuditService auditService,
            PlatformTransactionManager transactionManager
    ) {
        this.userRepository = userRepository;
        this.auditEventRepository = auditEventRepository;
        this.scannerHealthService = scannerHealthService;
        this.auditService = auditService;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
    }

    @Transactional(readOnly = true)
    public List<AdminUserDto> listUsers(
            DeployShieldPrincipal principal,
            String search,
            Role roleFilter,
            Boolean activeFilter
    ) {
        String q = (search == null || search.isBlank()) ? null : search.trim().toLowerCase(Locale.ROOT);
        return userRepository.findAllByOrganizationIdOrderByCreatedAtAsc(principal.getOrganizationId())
                .stream()
                .filter(u -> q == null
                        || u.getName().toLowerCase(Locale.ROOT).contains(q)
                        || u.getEmail().toLowerCase(Locale.ROOT).contains(q))
                .filter(u -> roleFilter == null || u.getRole() == roleFilter)
                .filter(u -> activeFilter == null || u.isActive() == activeFilter)
                .map(AdminUserDto::from)
                .toList();
    }

    @Transactional(readOnly = true)
    public AdminUserDto getUser(DeployShieldPrincipal principal, UUID userId) {
        User user = userRepository.findByIdAndOrganizationId(userId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("User not found."));
        return AdminUserDto.from(user);
    }

    public AdminUserDto updateUserRole(
            DeployShieldPrincipal principal,
            UUID targetUserId,
            Role newRole,
            String clientIp
    ) {
        if (targetUserId.equals(principal.getUserId()) && newRole != Role.ADMINISTRATOR) {
            throw new BadRequestException("SELF_DEMOTION_FORBIDDEN", "Administrators cannot demote their own account.");
        }

        record RoleChange(AdminUserDto dto, Role previousRole, String targetEmail) {}
        RoleChange changed = transactionTemplate.execute(status -> {
            User target = userRepository.findByIdAndOrganizationId(targetUserId, principal.getOrganizationId())
                    .orElseThrow(() -> new ResourceNotFoundException("User not found."));
            Role previous = target.getRole();
            if (previous == Role.ADMINISTRATOR && newRole != Role.ADMINISTRATOR && target.isActive()) {
                long activeAdmins = userRepository.countByOrganizationIdAndRoleAndActiveTrue(
                        principal.getOrganizationId(), Role.ADMINISTRATOR);
                if (activeAdmins <= 1) {
                    throw new ConflictException(
                            "LAST_ADMIN_REQUIRED",
                            "At least one active Administrator is required in the organization."
                    );
                }
            }
            target.setRole(newRole);
            User saved = userRepository.saveAndFlush(target);
            return new RoleChange(AdminUserDto.from(saved), previous, saved.getEmail());
        });
        if (changed == null) {
            throw new IllegalStateException("Role update failed.");
        }

        auditService.record(
                principal.getOrganizationId(),
                principal.getUserId(),
                principal.getEmail(),
                targetUserId,
                "USER_ROLE_CHANGED",
                "/api/v1/admin/users/" + targetUserId + "/role",
                "-",
                AuditResult.SUCCESS,
                clientIp,
                Map.of(
                        "targetEmail", changed.targetEmail(),
                        "fromRole", changed.previousRole().getLabel(),
                        "toRole", newRole.getLabel()
                )
        );
        return changed.dto();
    }

    public AdminUserDto updateUserStatus(
            DeployShieldPrincipal principal,
            UUID targetUserId,
            boolean active,
            String clientIp
    ) {
        if (targetUserId.equals(principal.getUserId()) && !active) {
            throw new BadRequestException("SELF_DISABLE_FORBIDDEN", "Administrators cannot disable their own account.");
        }

        record StatusChange(AdminUserDto dto, boolean previousActive, String targetEmail) {}
        StatusChange changed = transactionTemplate.execute(status -> {
            User target = userRepository.findByIdAndOrganizationId(targetUserId, principal.getOrganizationId())
                    .orElseThrow(() -> new ResourceNotFoundException("User not found."));
            boolean previous = target.isActive();
            if (!active && previous && target.getRole() == Role.ADMINISTRATOR) {
                long activeAdmins = userRepository.countByOrganizationIdAndRoleAndActiveTrue(
                        principal.getOrganizationId(), Role.ADMINISTRATOR);
                if (activeAdmins <= 1) {
                    throw new ConflictException(
                            "LAST_ADMIN_REQUIRED",
                            "Cannot disable the last active Administrator in the organization."
                    );
                }
            }
            target.setActive(active);
            User saved = userRepository.saveAndFlush(target);
            return new StatusChange(AdminUserDto.from(saved), previous, saved.getEmail());
        });
        if (changed == null) {
            throw new IllegalStateException("Status update failed.");
        }

        auditService.record(
                principal.getOrganizationId(),
                principal.getUserId(),
                principal.getEmail(),
                targetUserId,
                "USER_STATUS_CHANGED",
                "/api/v1/admin/users/" + targetUserId + "/status",
                "-",
                AuditResult.SUCCESS,
                clientIp,
                Map.of(
                        "targetEmail", changed.targetEmail(),
                        "fromActive", changed.previousActive(),
                        "toActive", active
                )
        );
        return changed.dto();
    }

    @Transactional(readOnly = true)
    public ProjectService.PagedResult<AuditEventDto> listAuditEvents(
            DeployShieldPrincipal principal,
            String action,
            AuditResult result,
            String actor,
            Integer page,
            Integer size
    ) {
        int safePage = Math.max(0, page != null ? page : 0);
        int safeSize = Math.min(200, Math.max(1, size != null ? size : 100));
        String actionFilter = (action == null || action.isBlank()) ? null : action.trim();
        String actorFilter = (actor == null || actor.isBlank()) ? null : actor.trim();

        Specification<AuditEvent> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            predicates.add(cb.equal(root.get("organizationId"), principal.getOrganizationId()));
            if (actionFilter != null) {
                predicates.add(cb.like(cb.lower(root.get("action")), "%" + actionFilter.toLowerCase(Locale.ROOT) + "%"));
            }
            if (actorFilter != null) {
                predicates.add(cb.like(cb.lower(root.get("actorEmail")), "%" + actorFilter.toLowerCase(Locale.ROOT) + "%"));
            }
            if (result != null) {
                predicates.add(cb.equal(root.get("result"), result));
            }
            return cb.and(predicates.toArray(Predicate[]::new));
        };

        Page<AuditEvent> events = auditEventRepository.findAll(
                spec,
                PageRequest.of(safePage, safeSize, Sort.by(Sort.Direction.DESC, "occurredAt"))
        );

        List<AuditEventDto> dtos = events.getContent().stream().map(AuditEventDto::from).toList();
        return new ProjectService.PagedResult<>(dtos, events.getTotalElements());
    }

    public List<ScannerHealthDto> getScannerHealth() {
        return scannerHealthService.evaluateAndPersistHealth();
    }

    public List<ScannerHealthDto> updateScannerDatabases(DeployShieldPrincipal principal, String clientIp) {
        return scannerHealthService.triggerDatabaseUpdate(principal, clientIp);
    }
}
