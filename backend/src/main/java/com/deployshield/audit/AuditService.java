package com.deployshield.audit;

import java.time.Instant;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuditService {

    private final AuditEventRepository auditEventRepository;

    public AuditService(AuditEventRepository auditEventRepository) {
        this.auditEventRepository = auditEventRepository;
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
        String safeActor = (actorEmail == null || actorEmail.isBlank()) ? "anonymous" : actorEmail;
        String safeProject = (projectName == null || projectName.isBlank()) ? "-" : projectName;
        auditEventRepository.save(new AuditEvent(
                Instant.now(),
                organizationId,
                actorUserId,
                safeActor,
                action,
                resource,
                safeProject,
                result,
                sourceIp
        ));
    }
}
