package com.deployshield.admin;

import com.deployshield.audit.AuditResult;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.project.ProjectService;
import com.deployshield.user.Role;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import java.util.UUID;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/admin")
@PreAuthorize("hasRole('ADMINISTRATOR')")
@Tag(name = "Administration", description = "Organization-scoped user governance, audit log queries, and scanner health")
public class AdminController {

    private final AdminService adminService;

    public AdminController(AdminService adminService) {
        this.adminService = adminService;
    }

    @GetMapping("/users")
    @Operation(summary = "List users in the administrator's organization")
    public ResponseEntity<List<AdminUserDto>> users(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @RequestParam(required = false) String search,
            @RequestParam(required = false) String role,
            @RequestParam(required = false) Boolean active
    ) {
        Role roleFilter = role != null && !role.isBlank() ? Role.fromValue(role) : null;
        return ResponseEntity.ok(adminService.listUsers(principal, search, roleFilter, active));
    }

    @GetMapping("/users/{userId}")
    @Operation(summary = "Get details of a user in the administrator's organization")
    public ResponseEntity<AdminUserDto> user(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID userId
    ) {
        return ResponseEntity.ok(adminService.getUser(principal, userId));
    }

    @PatchMapping("/users/{userId}/role")
    @Operation(summary = "Update a user's RBAC role")
    public ResponseEntity<AdminUserDto> updateUserRole(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID userId,
            @Valid @RequestBody UpdateUserRoleRequest requestBody,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(adminService.updateUserRole(
                principal, userId, requestBody.role(), request.getRemoteAddr()
        ));
    }

    @PatchMapping("/users/{userId}/status")
    @Operation(summary = "Enable or disable a user account")
    public ResponseEntity<AdminUserDto> updateUserStatus(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID userId,
            @Valid @RequestBody UpdateUserStatusRequest requestBody,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(adminService.updateUserStatus(
                principal, userId, requestBody.active(), request.getRemoteAddr()
        ));
    }

    @GetMapping("/audit")
    @Operation(summary = "List and filter organization-scoped security audit events")
    public ResponseEntity<List<AuditEventDto>> audit(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @RequestParam(required = false) String action,
            @RequestParam(required = false) String result,
            @RequestParam(required = false) String actor,
            @RequestParam(required = false) Integer page,
            @RequestParam(required = false) Integer size
    ) {
        AuditResult resultFilter = parseAuditResult(result);
        ProjectService.PagedResult<AuditEventDto> paged =
                adminService.listAuditEvents(principal, action, resultFilter, actor, page, size);
        return ResponseEntity.ok()
                .header("X-Total-Count", Long.toString(paged.totalCount()))
                .body(paged.items());
    }

    @GetMapping("/scanner-health")
    @Operation(summary = "Report live scanner worker, DB cache, and queue health")
    public ResponseEntity<List<ScannerHealthDto>> scannerHealth() {
        return ResponseEntity.ok(adminService.getScannerHealth());
    }

    @PostMapping("/scanner-health/update-db")
    @Operation(summary = "Trigger controlled vulnerability DB and checks cache update")
    public ResponseEntity<List<ScannerHealthDto>> updateScannerDb(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(adminService.updateScannerDatabases(principal, request.getRemoteAddr()));
    }

    private static AuditResult parseAuditResult(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return AuditResult.valueOf(raw.trim().toUpperCase(java.util.Locale.ROOT));
        } catch (IllegalArgumentException ex) {
            throw new BadRequestException("INVALID_AUDIT_RESULT", "Unsupported audit result filter: " + raw);
        }
    }
}
