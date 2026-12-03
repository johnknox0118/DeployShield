package com.deployshield.audit;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.slf4j.MDC;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuditService {

    public static final String CORRELATION_ID_MDC_KEY = "correlationId";

    private final AuditEventRepository auditEventRepository;
    private final ObjectMapper objectMapper;

    public AuditService(AuditEventRepository auditEventRepository, ObjectMapper objectMapper) {
        this.auditEventRepository = auditEventRepository;
        this.objectMapper = objectMapper;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void record(
            UUID organizationId,
            UUID actorUserId,
            String actorEmail,
            String action,
            String resource,
            String projectName,
            AuditResult result,
            String sourceIp
    ) {
        record(organizationId, actorUserId, actorEmail, null, action, resource, projectName, result, sourceIp, null);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void record(
            UUID organizationId,
            UUID actorUserId,
            String actorEmail,
            UUID targetResourceId,
            String action,
            String resource,
            String projectName,
            AuditResult result,
            String sourceIp,
            Map<String, Object> metadata
    ) {
        String safeActor = (actorEmail == null || actorEmail.isBlank()) ? "anonymous" : truncate(actorEmail, 254);
        String safeProject = (projectName == null || projectName.isBlank()) ? "-" : truncate(projectName, 120);
        String safeResource = (resource == null || resource.isBlank()) ? "-" : truncate(resource, 180);
        String safeAction = truncate(action, 120);
        String correlationId = truncate(MDC.get(CORRELATION_ID_MDC_KEY), 64);
        String metadataJson = serializeMetadata(metadata);

        auditEventRepository.save(new AuditEvent(
                Instant.now(),
                organizationId,
                actorUserId,
                targetResourceId,
                safeActor,
                safeAction,
                safeResource,
                safeProject,
                result,
                truncate(sourceIp, 64),
                correlationId,
                metadataJson
        ));
    }

    private String serializeMetadata(Map<String, Object> metadata) {
        if (metadata == null || metadata.isEmpty()) {
            return null;
        }
        try {
            return objectMapper.writeValueAsString(metadata);
        } catch (JsonProcessingException ex) {
            return "{\"serializationError\":true}";
        }
    }

    private static String truncate(String value, int maxLen) {
        if (value == null) {
            return null;
        }
        return value.length() <= maxLen ? value : value.substring(0, maxLen);
    }
}
