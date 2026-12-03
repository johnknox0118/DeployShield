package com.deployshield.admin;

import com.deployshield.audit.AuditEvent;
import com.deployshield.audit.AuditResult;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;

public record AuditEventDto(
        String id,
        String time,
        String actor,
        String action,
        String resource,
        String project,
        AuditResult result
) {
    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneOffset.UTC);

    public static AuditEventDto from(AuditEvent e) {
        return new AuditEventDto(
                e.getId().toString(),
                TIME_FMT.format(e.getOccurredAt()),
                e.getActorEmail(),
                e.getAction(),
                e.getResource(),
                e.getProjectName(),
                e.getResult()
        );
    }
}
