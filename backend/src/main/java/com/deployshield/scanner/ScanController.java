package com.deployshield.scanner;

import com.deployshield.admin.ScannerHealthDto;
import com.deployshield.auth.DeployShieldPrincipal;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

@RestController
@RequestMapping("/api/v1/scans")
@Tag(name = "Scans", description = "Sandboxed container & source security scan orchestration and live SSE events")
public class ScanController {

    private final ScanService scanService;
    private final ScannerHealthService scannerHealthService;

    public ScanController(ScanService scanService, ScannerHealthService scannerHealthService) {
        this.scanService = scanService;
        this.scannerHealthService = scannerHealthService;
    }

    @PostMapping
    @PreAuthorize("hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR') and @projectAccess.canAccess(#requestBody.projectId(), authentication)")
    @Operation(summary = "Queue a real security scan against a READY source")
    public ResponseEntity<StartScanResponseDto> start(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @Valid @RequestBody StartScanRequest requestBody,
            HttpServletRequest request
    ) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(scanService.startScan(principal, requestBody, request.getRemoteAddr()));
    }

    @GetMapping
    @Operation(summary = "List scans belonging to the authenticated user's organization")
    public ResponseEntity<List<ScanSummaryDto>> list(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @RequestParam(required = false) UUID projectId
    ) {
        return ResponseEntity.ok(scanService.listScans(principal, projectId));
    }

    @GetMapping("/health")
    @Operation(summary = "Check sanitized scanner worker & DB availability for authenticated users")
    public ResponseEntity<List<ScannerHealthDto>> health() {
        return ResponseEntity.ok(scannerHealthService.evaluateAndPersistHealth());
    }

    @GetMapping("/{scanId}")
    @Operation(summary = "Get scan summary and progress metadata")
    public ResponseEntity<ScanSummaryDto> get(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID scanId
    ) {
        return ResponseEntity.ok(scanService.getScan(principal, scanId));
    }

    @PostMapping("/{scanId}/cancel")
    @PreAuthorize("hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Request cancellation of a queued or running scan")
    public ResponseEntity<Void> cancel(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID scanId,
            HttpServletRequest request
    ) {
        scanService.cancelScan(principal, scanId, request.getRemoteAddr());
        return ResponseEntity.noContent().build();
    }

    @GetMapping(value = "/{scanId}/events", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    @Operation(summary = "Stream authenticated SSE scan progress and completion events")
    public SseEmitter events(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID scanId,
            @RequestHeader(value = "Last-Event-ID", required = false) String lastEventIdHeader,
            @RequestParam(value = "lastEventId", required = false) Long lastEventIdParam,
            HttpServletRequest request
    ) {
        Long lastEventId = parseLastEventId(lastEventIdHeader, lastEventIdParam);
        return scanService.streamEvents(principal, scanId, lastEventId, request.getRemoteAddr());
    }

    private static Long parseLastEventId(String header, Long param) {
        if (header != null && !header.isBlank()) {
            try {
                return Long.parseLong(header.trim());
            } catch (NumberFormatException ignored) {
            }
        }
        return param;
    }
}
