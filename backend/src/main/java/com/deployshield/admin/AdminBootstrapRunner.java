package com.deployshield.admin;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.config.AdminBootstrapProperties;
import com.deployshield.organization.Organization;
import com.deployshield.organization.OrganizationService;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import java.util.Locale;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Explicit opt-in administrator bootstrap. Runs only when both
 * {@code DEPLOYSHIELD_BOOTSTRAP_ADMIN_EMAIL} and {@code DEPLOYSHIELD_BOOTSTRAP_ADMIN_PASSWORD}
 * are configured; never creates an administrator with a default password.
 */
@Component
public class AdminBootstrapRunner implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AdminBootstrapRunner.class);
    private static final int MIN_PASSWORD_LENGTH = 12;

    private final AdminBootstrapProperties properties;
    private final UserRepository userRepository;
    private final OrganizationService organizationService;
    private final PasswordEncoder passwordEncoder;
    private final AuditService auditService;
    private final TransactionTemplate transactionTemplate;

    public AdminBootstrapRunner(
            AdminBootstrapProperties properties,
            UserRepository userRepository,
            OrganizationService organizationService,
            PasswordEncoder passwordEncoder,
            AuditService auditService,
            PlatformTransactionManager transactionManager
    ) {
        this.properties = properties;
        this.userRepository = userRepository;
        this.organizationService = organizationService;
        this.passwordEncoder = passwordEncoder;
        this.auditService = auditService;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
    }

    @Override
    public void run(ApplicationArguments args) {
        String email = properties.email() != null ? properties.email().trim().toLowerCase(Locale.ROOT) : "";
        String password = properties.password() != null ? properties.password() : "";
        if (email.isEmpty() && password.isEmpty()) {
            return;
        }
        if (email.isEmpty() || password.isBlank()) {
            log.warn("Admin bootstrap skipped: both email and password must be explicitly provided.");
            return;
        }
        if (password.length() < MIN_PASSWORD_LENGTH) {
            log.warn("Admin bootstrap skipped: bootstrap password must be at least {} characters.", MIN_PASSWORD_LENGTH);
            return;
        }

        User created = transactionTemplate.execute(status -> {
            if (userRepository.existsByEmailIgnoreCase(email)) {
                return null;
            }
            Organization org = organizationService.getOrCreateDefaultOrganization();
            String displayName = (properties.name() != null && !properties.name().isBlank())
                    ? properties.name().trim()
                    : "System Administrator";
            return userRepository.save(new User(
                    org,
                    displayName,
                    email,
                    passwordEncoder.encode(password),
                    Role.ADMINISTRATOR
            ));
        });

        if (created != null) {
            auditService.record(
                    created.getOrganization().getId(),
                    created.getId(),
                    created.getEmail(),
                    created.getId(),
                    "ADMIN_BOOTSTRAP",
                    "/system/bootstrap",
                    "-",
                    AuditResult.SUCCESS,
                    "127.0.0.1",
                    Map.of("role", Role.ADMINISTRATOR.getLabel())
            );
            log.info("Bootstrapped explicitly configured system administrator account for {}", email);
        }
    }
}
