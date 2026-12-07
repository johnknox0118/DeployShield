package com.deployshield.integration.security;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.integration.CiIntegrationCredentialEntity;
import com.deployshield.integration.CiIntegrationCredentialRepository;
import com.deployshield.integration.CiIntegrationEntity;
import com.deployshield.integration.CiIntegrationRepository;
import com.deployshield.integration.provider.ConnectivityStatus;
import com.deployshield.integration.provider.CredentialStatus;
import com.deployshield.integration.provider.IntegrationStatus;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Authenticates opaque machine bearer tokens strictly on /api/v1/ci/** endpoints.
 * Browser session cookies are ignored/rejected; query string tokens are forbidden.
 */
public class MachineAuthenticationFilter extends OncePerRequestFilter {

    private final CiIntegrationCredentialRepository credentialRepository;
    private final CiIntegrationRepository integrationRepository;
    private final MachineTokenHasher tokenHasher;
    private final MachineRateLimiter rateLimiter;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;
    private final Clock clock;
    private final TransactionTemplate txTemplate;

    public MachineAuthenticationFilter(
            CiIntegrationCredentialRepository credentialRepository,
            CiIntegrationRepository integrationRepository,
            MachineTokenHasher tokenHasher,
            MachineRateLimiter rateLimiter,
            AuditService auditService,
            ObjectMapper objectMapper,
            Clock clock,
            PlatformTransactionManager txManager
    ) {
        this.credentialRepository = credentialRepository;
        this.integrationRepository = integrationRepository;
        this.tokenHasher = tokenHasher;
        this.rateLimiter = rateLimiter;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
        this.clock = clock;
        this.txTemplate = new TransactionTemplate(txManager);
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path == null || !path.startsWith("/api/v1/ci/");
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        String clientIp = request.getRemoteAddr();
        if (!rateLimiter.tryAcquire("ci-ip:" + clientIp)) {
            reject(response, HttpStatus.TOO_MANY_REQUESTS, "RATE_LIMIT_EXCEEDED", "Too many CI API requests.");
            return;
        }

        // Forbid passing bearer tokens in query parameters
        String qs = request.getQueryString();
        if (qs != null && (qs.contains("token=") || qs.contains("access_token=") || qs.contains("bearer="))) {
            reject(response, HttpStatus.UNAUTHORIZED, "TOKEN_IN_QUERY_FORBIDDEN",
                    "Bearer tokens must be passed via Authorization header, never query strings.");
            return;
        }

        String authHeader = request.getHeader("Authorization");
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            reject(response, HttpStatus.UNAUTHORIZED, "MISSING_MACHINE_TOKEN",
                    "Machine Authorization Bearer token required on CI endpoints (browser sessions are not accepted).");
            return;
        }

        String rawToken = authHeader.substring("Bearer ".length()).trim();
        if (!tokenHasher.hasValidPrefix(rawToken)) {
            reject(response, HttpStatus.UNAUTHORIZED, "INVALID_MACHINE_TOKEN", "Invalid machine credential format.");
            return;
        }

        String presentedHash = tokenHasher.sha256Hex(rawToken);
        CiIntegrationCredentialEntity cred = credentialRepository.findByTokenHash(presentedHash).orElse(null);
        if (cred == null || !tokenHasher.constantTimeHashEquals(presentedHash, cred.getTokenHash())) {
            auditService.record(null, null, "machine:unknown", null, "MACHINE_AUTH_FAILED",
                    request.getRequestURI(), "-", AuditResult.DENIED, clientIp, Map.of("reason", "unknown_token"));
            reject(response, HttpStatus.UNAUTHORIZED, "INVALID_MACHINE_TOKEN", "Machine credential is invalid.");
            return;
        }

        Instant now = clock.instant();
        if (cred.getStatus() != CredentialStatus.ACTIVE) {
            auditService.record(cred.getOrganizationId(), null, "machine:" + cred.getPublicCredentialId(), cred.getId(),
                    "MACHINE_AUTH_FAILED", request.getRequestURI(), "-", AuditResult.DENIED, clientIp,
                    Map.of("reason", "credential_" + cred.getStatus()));
            reject(response, HttpStatus.UNAUTHORIZED, "CREDENTIAL_REVOKED_OR_INACTIVE", "Machine credential is no longer active.");
            return;
        }
        if (!cred.getExpiresAt().isAfter(now)) {
            cred.setStatus(CredentialStatus.EXPIRED);
            cred.setUpdatedAt(now);
            credentialRepository.save(cred);
            auditService.record(cred.getOrganizationId(), null, "machine:" + cred.getPublicCredentialId(), cred.getId(),
                    "MACHINE_AUTH_FAILED", request.getRequestURI(), "-", AuditResult.DENIED, clientIp,
                    Map.of("reason", "credential_expired"));
            reject(response, HttpStatus.UNAUTHORIZED, "CREDENTIAL_EXPIRED", "Machine credential has expired.");
            return;
        }

        CiIntegrationEntity integration = integrationRepository
                .findByIdAndOrganizationId(cred.getIntegrationId(), cred.getOrganizationId())
                .orElse(null);
        if (integration == null || integration.getStatus() != IntegrationStatus.ACTIVE) {
            auditService.record(cred.getOrganizationId(), null, "machine:" + cred.getPublicCredentialId(), cred.getIntegrationId(),
                    "MACHINE_AUTH_FAILED", request.getRequestURI(), "-", AuditResult.DENIED, clientIp,
                    Map.of("reason", "integration_disabled"));
            reject(response, HttpStatus.FORBIDDEN, "INTEGRATION_DISABLED", "CI integration is disabled or revoked.");
            return;
        }

        if (!rateLimiter.tryAcquire("ci-cred:" + cred.getId())) {
            reject(response, HttpStatus.TOO_MANY_REQUESTS, "RATE_LIMIT_EXCEEDED", "Rate limit exceeded for credential.");
            return;
        }

        UUID credId = cred.getId();
        UUID integId = integration.getId();
        txTemplate.executeWithoutResult(status -> {
            credentialRepository.touchLastUsedAt(credId, now);
            integrationRepository.updateConnectivityState(
                    integId, ConnectivityStatus.VERIFIED,
                    "Verified live authenticated CI request at " + now, now);
        });

        Set<MachineScope> scopes = parseScopes(cred.getAllowedScopesJson());
        List<SimpleGrantedAuthority> authorities = scopes.stream()
                .map(s -> new SimpleGrantedAuthority("SCOPE_" + s.name()))
                .collect(Collectors.toList());

        MachinePrincipal principal = new MachinePrincipal(
                cred.getId(),
                cred.getPublicCredentialId(),
                cred.getOrganizationId(),
                integration.getId(),
                integration.getProjectId(),
                integration.getProviderType(),
                integration.getCanonicalRepoIdentity(),
                integration.getRepositoryUrl(),
                parseList(integration.getAllowedGitRefsJson()),
                parseList(integration.getAllowedEnvironmentsJson()),
                scopes,
                cred.getExpiresAt()
        );

        var authToken = new UsernamePasswordAuthenticationToken(principal, null, authorities);
        SecurityContextHolder.getContext().setAuthentication(authToken);
        try {
            filterChain.doFilter(request, response);
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    private void reject(HttpServletResponse response, HttpStatus status, String code, String message) throws IOException {
        SecurityContextHolder.clearContext();
        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getWriter().write(objectMapper.writeValueAsString(Map.of(
                "code", code,
                "message", message
        )));
    }

    private Set<MachineScope> parseScopes(String json) {
        Set<MachineScope> out = new LinkedHashSet<>();
        for (String s : parseList(json)) {
            try {
                out.add(MachineScope.fromString(s));
            } catch (IllegalArgumentException ignored) {
            }
        }
        return out;
    }

    private List<String> parseList(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            return objectMapper.readValue(json, new TypeReference<List<String>>() {});
        } catch (Exception ex) {
            return List.of();
        }
    }
}
