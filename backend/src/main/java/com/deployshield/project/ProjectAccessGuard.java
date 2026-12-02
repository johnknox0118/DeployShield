package com.deployshield.project;

import com.deployshield.auth.DeployShieldPrincipal;
import java.util.UUID;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Authorization guard for {@code @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")}
 * enforcing organization-level project ownership server-side.
 */
@Component("projectAccess")
public class ProjectAccessGuard {

    private final ProjectRepository projectRepository;

    public ProjectAccessGuard(ProjectRepository projectRepository) {
        this.projectRepository = projectRepository;
    }

    @Transactional(readOnly = true)
    public boolean canAccess(UUID projectId, Authentication authentication) {
        if (projectId == null || authentication == null || !authentication.isAuthenticated()) {
            return false;
        }
        if (!(authentication.getPrincipal() instanceof DeployShieldPrincipal principal)) {
            return false;
        }
        return projectRepository.existsByIdAndOrganizationId(projectId, principal.getOrganizationId());
    }
}
