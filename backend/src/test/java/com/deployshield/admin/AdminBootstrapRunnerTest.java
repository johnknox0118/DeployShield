package com.deployshield.admin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.common.BaseEntity;
import com.deployshield.config.AdminBootstrapProperties;
import com.deployshield.organization.Organization;
import com.deployshield.organization.OrganizationService;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.SimpleTransactionStatus;

@ExtendWith(MockitoExtension.class)
class AdminBootstrapRunnerTest {

    @Mock
    private UserRepository userRepository;
    @Mock
    private OrganizationService organizationService;
    @Mock
    private AuditService auditService;
    @Mock
    private PlatformTransactionManager transactionManager;

    private final PasswordEncoder passwordEncoder = new BCryptPasswordEncoder(4);

    @BeforeEach
    void setUp() {
        lenient().when(transactionManager.getTransaction(any())).thenReturn(new SimpleTransactionStatus());
    }

    @Test
    void skipsWhenUnconfiguredOrWeakPassword() {
        var emptyRunner = new AdminBootstrapRunner(
                new AdminBootstrapProperties("", "", "Admin"),
                userRepository, organizationService, passwordEncoder, auditService, transactionManager
        );
        emptyRunner.run(new DefaultApplicationArguments());
        verify(userRepository, never()).save(any());

        var weakRunner = new AdminBootstrapRunner(
                new AdminBootstrapProperties("admin@example.com", "short", "Admin"),
                userRepository, organizationService, passwordEncoder, auditService, transactionManager
        );
        weakRunner.run(new DefaultApplicationArguments());
        verify(userRepository, never()).save(any());
    }

    @Test
    void createsExplicitlyConfiguredAdministratorWithHashedPassword() throws Exception {
        Organization org = new Organization("Default", "default");
        setId(org, UUID.randomUUID());
        when(userRepository.existsByEmailIgnoreCase("sec-admin@example.com")).thenReturn(false);
        when(organizationService.getOrCreateDefaultOrganization()).thenReturn(org);
        when(userRepository.save(any(User.class))).thenAnswer(inv -> {
            User u = inv.getArgument(0);
            setId(u, UUID.randomUUID());
            return u;
        });

        var runner = new AdminBootstrapRunner(
                new AdminBootstrapProperties("Sec-Admin@Example.com", "VeryStrongAdminPass123!", "Root Admin"),
                userRepository, organizationService, passwordEncoder, auditService, transactionManager
        );
        runner.run(new DefaultApplicationArguments());

        ArgumentCaptor<User> captor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(captor.capture());
        User saved = captor.getValue();
        assertThat(saved.getEmail()).isEqualTo("sec-admin@example.com");
        assertThat(saved.getRole()).isEqualTo(Role.ADMINISTRATOR);
        assertThat(passwordEncoder.matches("VeryStrongAdminPass123!", saved.getPasswordHash())).isTrue();
        verify(auditService).record(
                eq(org.getId()), eq(saved.getId()), eq("sec-admin@example.com"),
                eq(saved.getId()), eq("ADMIN_BOOTSTRAP"), any(), any(), eq(AuditResult.SUCCESS), any(), any()
        );
    }

    private static void setId(BaseEntity entity, UUID id) throws Exception {
        var f = BaseEntity.class.getDeclaredField("id");
        f.setAccessible(true);
        f.set(entity, id);
    }
}
