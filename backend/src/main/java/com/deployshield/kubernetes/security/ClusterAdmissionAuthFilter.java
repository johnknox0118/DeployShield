package com.deployshield.kubernetes.security;

import com.deployshield.kubernetes.model.ClusterStatus;
import com.deployshield.kubernetes.model.KubernetesClusterEntity;
import com.deployshield.kubernetes.repository.KubernetesClusterRepository;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Authenticates Kubernetes admission webhook calls using cluster-scoped Bearer tokens.
 */
public class ClusterAdmissionAuthFilter extends OncePerRequestFilter {

    private final KubernetesClusterRepository clusterRepository;

    public ClusterAdmissionAuthFilter(KubernetesClusterRepository clusterRepository) {
        this.clusterRepository = clusterRepository;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String uri = request.getRequestURI();
        return uri == null || !uri.startsWith("/internal/admission/");
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        if (request.getQueryString() != null && request.getQueryString().toLowerCase().contains("token")) {
            reject(response, HttpStatus.UNAUTHORIZED, "Query parameter tokens are forbidden.");
            return;
        }
        String authHeader = request.getHeader("Authorization");
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            reject(response, HttpStatus.UNAUTHORIZED, "Missing cluster webhook Bearer token.");
            return;
        }
        String rawToken = authHeader.substring("Bearer ".length()).trim();
        if (rawToken.length() < 24) {
            reject(response, HttpStatus.UNAUTHORIZED, "Invalid cluster webhook Bearer token.");
            return;
        }
        String hash = sha256Hex(rawToken);
        Optional<KubernetesClusterEntity> match = clusterRepository.findByWebhookTokenHashAndStatus(hash, ClusterStatus.ACTIVE);
        if (match.isEmpty()) {
            reject(response, HttpStatus.UNAUTHORIZED, "Unknown or disabled cluster webhook credential.");
            return;
        }
        KubernetesClusterEntity cluster = match.get();
        UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken(
                cluster,
                null,
                List.of(new SimpleGrantedAuthority("ROLE_K8S_ADMISSION"))
        );
        SecurityContextHolder.getContext().setAuthentication(auth);
        try {
            filterChain.doFilter(request, response);
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    private static void reject(HttpServletResponse response, HttpStatus status, String message) throws IOException {
        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getWriter().write("{\"code\":\"ADMISSION_UNAUTHORIZED\",\"message\":\"" + message.replace("\"", "'") + "\"}");
    }

    public static String sha256Hex(String raw) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(raw.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }
}
