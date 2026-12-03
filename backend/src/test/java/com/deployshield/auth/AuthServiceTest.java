package com.deployshield.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.common.ConflictException;
import com.deployshield.organization.Organization;
import com.deployshield.organization.OrganizationService;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.SimpleTransactionStatus;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    @Mock
    private AuthenticationManager authenticationManager;
    @Mock
    private SecurityContextRepository securityContextRepository;
    @Mock
    private UserRepository userRepository;
    @Mock
    private OrganizationService organizationService;
    @Mock
    private AuditService auditService;
    @Mock
    private PlatformTransactionManager transactionManager;
    @Mock
    private HttpServletRequest request;
    @Mock
    private HttpServletResponse response;

    private PasswordEncoder passwordEncoder;
    private AuthService authService;

    @BeforeEach
    void setUp() {
        passwordEncoder = new BCryptPasswordEncoder(4);
        org.mockito.Mockito.lenient()
                .when(transactionManager.getTransaction(any()))
                .thenReturn(new SimpleTransactionStatus());
        authService = new AuthService(
                authenticationManager,
                securityContextRepository,
                userRepository,
                organizationService,
                passwordEncoder,
                auditService,
                transactionManager
        );
    }

    @Test
    void registerHashesPasswordAssignsDeveloperRoleAndSetsDemoFalse() throws Exception {
        Organization org = new Organization("Dev User Workspace", "org-1234567890abcdef");
        setEntityId(org, UUID.randomUUID());
        when(userRepository.existsByEmailIgnoreCase("dev@example.com")).thenReturn(false);
        when(organizationService.createTenantOrganizationForUser("Dev User")).thenReturn(org);
        when(userRepository.save(any(User.class))).thenAnswer(inv -> {
            User u = inv.getArgument(0);
            setEntityId(u, UUID.randomUUID());
            return u;
        });
        when(request.getRemoteAddr()).thenReturn("127.0.0.1");

        AuthUserDto dto = authService.register(
                new RegisterRequest("Dev User", "Dev@Example.com", "StrongPass123!"),
                request,
                response
        );

        ArgumentCaptor<User> saved = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(saved.capture());
        assertThat(saved.getValue().getEmail()).isEqualTo("dev@example.com");
        assertThat(saved.getValue().getRole()).isEqualTo(Role.DEVELOPER);
        assertThat(passwordEncoder.matches("StrongPass123!", saved.getValue().getPasswordHash())).isTrue();
        assertThat(dto.role()).isEqualTo(Role.DEVELOPER);
        assertThat(dto.demo()).isFalse();
        verify(auditService).record(any(), any(), eq("dev@example.com"), eq("AUTH_REGISTER"), any(), any(), eq(AuditResult.SUCCESS), eq("127.0.0.1"));
    }

    @Test
    void registerRejectsDuplicateEmail() {
        when(userRepository.existsByEmailIgnoreCase("dup@example.com")).thenReturn(true);

        assertThatThrownBy(() -> authService.register(
                new RegisterRequest("Dup User", "dup@example.com", "StrongPass123!"),
                request,
                response
        )).isInstanceOf(ConflictException.class);
    }

    @Test
    void failedLoginRecordsDeniedAuditAndThrowsBadCredentials() {
        when(request.getRemoteAddr()).thenReturn("127.0.0.1");
        when(authenticationManager.authenticate(any())).thenThrow(new BadCredentialsException("bad"));

        assertThatThrownBy(() -> authService.login(
                new LoginRequest("bad@example.com", "wrongpassword"),
                request,
                response
        )).isInstanceOf(BadCredentialsException.class);

        verify(auditService).record(any(), any(), eq("bad@example.com"), eq("AUTH_LOGIN"), any(), any(), eq(AuditResult.DENIED), eq("127.0.0.1"));
    }

    private static void setEntityId(com.deployshield.common.BaseEntity entity, UUID id) {
        try {
            var field = com.deployshield.common.BaseEntity.class.getDeclaredField("id");
            field.setAccessible(true);
            field.set(entity, id);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
    }
}
