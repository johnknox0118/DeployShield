package com.deployshield.auth;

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
import java.util.Locale;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class AuthService {

    private final AuthenticationManager authenticationManager;
    private final SecurityContextRepository securityContextRepository;
    private final UserRepository userRepository;
    private final OrganizationService organizationService;
    private final PasswordEncoder passwordEncoder;
    private final AuditService auditService;
    private final TransactionTemplate transactionTemplate;

    public AuthService(
            AuthenticationManager authenticationManager,
            SecurityContextRepository securityContextRepository,
            UserRepository userRepository,
            OrganizationService organizationService,
            PasswordEncoder passwordEncoder,
            AuditService auditService,
            PlatformTransactionManager transactionManager
    ) {
        this.authenticationManager = authenticationManager;
        this.securityContextRepository = securityContextRepository;
        this.userRepository = userRepository;
        this.organizationService = organizationService;
        this.passwordEncoder = passwordEncoder;
        this.auditService = auditService;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
    }

    public AuthUserDto login(LoginRequest req, HttpServletRequest request, HttpServletResponse response) {
        String normalizedEmail = req.email().trim().toLowerCase(Locale.ROOT);
        String clientIp = request.getRemoteAddr();
        try {
            Authentication auth = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(normalizedEmail, req.password())
            );
            SecurityContext context = SecurityContextHolder.createEmptyContext();
            context.setAuthentication(auth);
            SecurityContextHolder.setContext(context);
            securityContextRepository.saveContext(context, request, response);

            DeployShieldPrincipal principal = (DeployShieldPrincipal) auth.getPrincipal();
            auditService.record(
                    principal.getOrganizationId(),
                    principal.getUserId(),
                    principal.getEmail(),
                    "AUTH_LOGIN",
                    "/api/v1/auth/login",
                    "-",
                    AuditResult.SUCCESS,
                    clientIp
            );
            return principal.toDto();
        } catch (AuthenticationException ex) {
            auditService.record(
                    null,
                    null,
                    normalizedEmail,
                    "AUTH_LOGIN",
                    "/api/v1/auth/login",
                    "-",
                    AuditResult.DENIED,
                    clientIp
            );
            throw new BadCredentialsException("Invalid email or password.");
        }
    }

    public AuthUserDto register(RegisterRequest req, HttpServletRequest request, HttpServletResponse response) {
        String normalizedEmail = req.email().trim().toLowerCase(Locale.ROOT);
        User user = transactionTemplate.execute(status -> {
            if (userRepository.existsByEmailIgnoreCase(normalizedEmail)) {
                throw new ConflictException("EMAIL_IN_USE", "An account with this email already exists.");
            }

            Organization organization = organizationService.createTenantOrganizationForUser(req.name());
            // Public registration creates an isolated organization and assigns least-privilege Developer role.
            return userRepository.save(new User(
                    organization,
                    req.name().trim(),
                    normalizedEmail,
                    passwordEncoder.encode(req.password()),
                    Role.DEVELOPER
            ));
        });
        if (user == null) {
            throw new IllegalStateException("User persistence returned null");
        }

        DeployShieldPrincipal principal = new DeployShieldPrincipal(user);
        Authentication auth = new UsernamePasswordAuthenticationToken(
                principal,
                null,
                principal.getAuthorities()
        );
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(auth);
        SecurityContextHolder.setContext(context);
        securityContextRepository.saveContext(context, request, response);

        auditService.record(
                principal.getOrganizationId(),
                user.getId(),
                user.getEmail(),
                "AUTH_REGISTER",
                "/api/v1/auth/register",
                "-",
                AuditResult.SUCCESS,
                request.getRemoteAddr()
        );
        return principal.toDto();
    }

    public void logout(DeployShieldPrincipal principal, HttpServletRequest request, HttpServletResponse response) {
        if (principal != null) {
            auditService.record(
                    principal.getOrganizationId(),
                    principal.getUserId(),
                    principal.getEmail(),
                    "AUTH_LOGOUT",
                    "/api/v1/auth/logout",
                    "-",
                    AuditResult.SUCCESS,
                    request.getRemoteAddr()
            );
        }
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        new SecurityContextLogoutHandler().logout(request, response, auth);
    }
}
