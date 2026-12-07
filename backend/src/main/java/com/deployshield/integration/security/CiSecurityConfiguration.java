package com.deployshield.integration.security;

import com.deployshield.audit.AuditService;
import com.deployshield.integration.CiIntegrationCredentialRepository;
import com.deployshield.integration.CiIntegrationRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Clock;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.transaction.PlatformTransactionManager;

/**
 * Registers the stateless machine bearer-token filter outside @WebMvcTest web slices
 * and disables automatic root servlet chain registration so it runs strictly inside
 * @Order(1) ciMachineSecurityFilterChain (/api/v1/ci/**).
 */
@Configuration
public class CiSecurityConfiguration {

    @Bean
    public MachineAuthenticationFilter machineAuthenticationFilter(
            CiIntegrationCredentialRepository credentialRepository,
            CiIntegrationRepository integrationRepository,
            MachineTokenHasher tokenHasher,
            MachineRateLimiter rateLimiter,
            AuditService auditService,
            ObjectMapper objectMapper,
            Clock clock,
            PlatformTransactionManager txManager
    ) {
        return new MachineAuthenticationFilter(
                credentialRepository,
                integrationRepository,
                tokenHasher,
                rateLimiter,
                auditService,
                objectMapper,
                clock,
                txManager
        );
    }

    @Bean
    public FilterRegistrationBean<MachineAuthenticationFilter> machineAuthenticationFilterRegistration(
            MachineAuthenticationFilter filter
    ) {
        FilterRegistrationBean<MachineAuthenticationFilter> registration = new FilterRegistrationBean<>(filter);
        registration.setEnabled(false);
        return registration;
    }
}
