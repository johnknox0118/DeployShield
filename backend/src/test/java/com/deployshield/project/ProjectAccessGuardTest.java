package com.deployshield.project;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.organization.Organization;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;

@ExtendWith(MockitoExtension.class)
class ProjectAccessGuardTest {

    @Mock
    private ProjectRepository projectRepository;

    @Test
    void enforcesOrganizationBoundaryForProjectAccess() throws Exception {
        UUID orgId = UUID.randomUUID();
        UUID projectId = UUID.randomUUID();
        Organization org = new Organization("Org A", "org-a");
        var idField = org.getClass().getSuperclass().getDeclaredField("id");
        idField.setAccessible(true);
        idField.set(org, orgId);

        User user = new User(org, "Alice", "alice@example.com", "hash", Role.DEVELOPER);
        idField.set(user, UUID.randomUUID());

        DeployShieldPrincipal principal = new DeployShieldPrincipal(user);
        var auth = new UsernamePasswordAuthenticationToken(principal, null, principal.getAuthorities());
        ProjectAccessGuard guard = new ProjectAccessGuard(projectRepository);

        when(projectRepository.existsByIdAndOrganizationId(projectId, orgId)).thenReturn(true);
        assertThat(guard.canAccess(projectId, auth)).isTrue();

        UUID otherProjectId = UUID.randomUUID();
        when(projectRepository.existsByIdAndOrganizationId(otherProjectId, orgId)).thenReturn(false);
        assertThat(guard.canAccess(otherProjectId, auth)).isFalse();
        assertThat(guard.canAccess(projectId, null)).isFalse();
    }
}
