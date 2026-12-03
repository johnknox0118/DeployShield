package com.deployshield.admin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.audit.AuditEventRepository;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.BaseEntity;
import com.deployshield.common.ConflictException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.organization.Organization;
import com.deployshield.scanner.ScannerHealthService;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.SimpleTransactionStatus;

@ExtendWith(MockitoExtension.class)
class AdminServiceTest {

    @Mock
    private UserRepository userRepository;
    @Mock
    private AuditEventRepository auditEventRepository;
    @Mock
    private ScannerHealthService scannerHealthService;
    @Mock
    private AuditService auditService;
    @Mock
    private PlatformTransactionManager transactionManager;

    private AdminService adminService;
    private Organization org;
    private User adminUser;
    private DeployShieldPrincipal adminPrincipal;

    @BeforeEach
    void setUp() throws Exception {
        lenient().when(transactionManager.getTransaction(any())).thenReturn(new SimpleTransactionStatus());
        adminService = new AdminService(userRepository, auditEventRepository, scannerHealthService, auditService, transactionManager);

        org = new Organization("Org A", "org-a");
        setId(org, UUID.randomUUID());
        adminUser = new User(org, "Admin", "admin@example.com", "$2a$12$secretHash", Role.ADMINISTRATOR);
        setId(adminUser, UUID.randomUUID());
        adminPrincipal = new DeployShieldPrincipal(adminUser);
    }

    @Test
    void preventsSelfDemotionSelfDisableAndLastAdminRemoval() throws Exception {
        assertThatThrownBy(() -> adminService.updateUserRole(adminPrincipal, adminUser.getId(), Role.DEVELOPER, "127.0.0.1"))
                .isInstanceOf(BadRequestException.class)
                .extracting("code").isEqualTo("SELF_DEMOTION_FORBIDDEN");

        assertThatThrownBy(() -> adminService.updateUserStatus(adminPrincipal, adminUser.getId(), false, "127.0.0.1"))
                .isInstanceOf(BadRequestException.class)
                .extracting("code").isEqualTo("SELF_DISABLE_FORBIDDEN");

        User otherAdmin = new User(org, "Other Admin", "other@example.com", "hash", Role.ADMINISTRATOR);
        setId(otherAdmin, UUID.randomUUID());
        when(userRepository.findByIdAndOrganizationId(otherAdmin.getId(), org.getId())).thenReturn(Optional.of(otherAdmin));
        when(userRepository.countByOrganizationIdAndRoleAndActiveTrue(org.getId(), Role.ADMINISTRATOR)).thenReturn(1L);

        assertThatThrownBy(() -> adminService.updateUserRole(adminPrincipal, otherAdmin.getId(), Role.DEVELOPER, "127.0.0.1"))
                .isInstanceOf(ConflictException.class)
                .extracting("code").isEqualTo("LAST_ADMIN_REQUIRED");

        assertThatThrownBy(() -> adminService.updateUserStatus(adminPrincipal, otherAdmin.getId(), false, "127.0.0.1"))
                .isInstanceOf(ConflictException.class)
                .extracting("code").isEqualTo("LAST_ADMIN_REQUIRED");
    }

    @Test
    void deniesCrossOrganizationUserLookupAndRecordsRoleAudit() throws Exception {
        UUID foreignUserId = UUID.randomUUID();
        when(userRepository.findByIdAndOrganizationId(foreignUserId, org.getId())).thenReturn(Optional.empty());

        assertThatThrownBy(() -> adminService.getUser(adminPrincipal, foreignUserId))
                .isInstanceOf(ResourceNotFoundException.class);

        User dev = new User(org, "Dev", "dev@example.com", "$2a$12$secret", Role.DEVELOPER);
        setId(dev, UUID.randomUUID());
        when(userRepository.findByIdAndOrganizationId(dev.getId(), org.getId())).thenReturn(Optional.of(dev));
        when(userRepository.saveAndFlush(any(User.class))).thenAnswer(inv -> inv.getArgument(0));

        AdminUserDto updated = adminService.updateUserRole(adminPrincipal, dev.getId(), Role.SECURITY_ANALYST, "127.0.0.1");
        assertThat(updated.role()).isEqualTo(Role.SECURITY_ANALYST);
        verify(auditService).record(
                eq(org.getId()), eq(adminUser.getId()), eq("admin@example.com"),
                eq(dev.getId()), eq("USER_ROLE_CHANGED"), any(), any(),
                eq(AuditResult.SUCCESS), eq("127.0.0.1"), any()
        );
    }

    private static void setId(BaseEntity entity, UUID id) throws Exception {
        var f = BaseEntity.class.getDeclaredField("id");
        f.setAccessible(true);
        f.set(entity, id);
    }
}
