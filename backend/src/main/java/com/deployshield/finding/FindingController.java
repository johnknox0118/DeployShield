package com.deployshield.finding;

import com.deployshield.auth.DeployShieldPrincipal;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import java.util.UUID;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/findings")
@Tag(name = "Findings", description = "Organization-scoped normalized security findings and governed review workflow")
public class FindingController {

    private final FindingService findingService;

    public FindingController(FindingService findingService) {
        this.findingService = findingService;
    }

    @GetMapping
    @Operation(summary = "List findings belonging to the authenticated user's organization")
    public ResponseEntity<List<FindingDto>> list(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @RequestParam(required = false) UUID projectId,
            @RequestParam(required = false) UUID scanId,
            @RequestParam(required = false) Severity severity,
            @RequestParam(required = false) FindingType type,
            @RequestParam(required = false) FindingStatus status
    ) {
        return ResponseEntity.ok(
                findingService.listFindings(principal, projectId, scanId, severity, type, status)
        );
    }

    @GetMapping("/{findingId}")
    @Operation(summary = "Get finding details by ID within the authenticated organization")
    public ResponseEntity<FindingDto> get(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID findingId
    ) {
        return ResponseEntity.ok(findingService.getFinding(principal, findingId));
    }

    @GetMapping("/{findingId}/history")
    @Operation(summary = "Get governed finding review history")
    public ResponseEntity<List<FindingReviewHistoryDto>> history(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID findingId
    ) {
        return ResponseEntity.ok(findingService.getFindingHistory(principal, findingId));
    }

    @PostMapping("/{findingId}/review")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST','REVIEWER','ADMINISTRATOR')")
    @Operation(summary = "Record a governed finding review transition with mandatory justification for exclusions")
    public ResponseEntity<FindingDto> review(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID findingId,
            @Valid @RequestBody ReviewFindingRequest requestBody,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(findingService.reviewFinding(
                principal, findingId, requestBody, request.getRemoteAddr()
        ));
    }

    @PatchMapping("/{findingId}")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST','REVIEWER','ADMINISTRATOR')")
    @Operation(summary = "Update finding triage status")
    public ResponseEntity<FindingDto> update(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID findingId,
            @Valid @RequestBody UpdateFindingStatusRequest requestBody,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(findingService.updateFindingStatus(
                principal, findingId, requestBody, request.getRemoteAddr()
        ));
    }
}
