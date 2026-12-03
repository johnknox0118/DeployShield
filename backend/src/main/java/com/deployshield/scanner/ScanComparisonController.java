package com.deployshield.scanner;

import com.deployshield.auth.DeployShieldPrincipal;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.UUID;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/projects/{projectId}/scans")
@Tag(name = "Scan Comparison", description = "Historical multi-revision scan diff and regression visibility")
public class ScanComparisonController {

    private final ScanComparisonService comparisonService;

    public ScanComparisonController(ScanComparisonService comparisonService) {
        this.comparisonService = comparisonService;
    }

    @GetMapping("/compare")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Compare two same-project scans with incomplete-scan and version-drift guards")
    public ResponseEntity<ScanComparisonDto> compare(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @RequestParam UUID baselineScanId,
            @RequestParam UUID targetScanId
    ) {
        return ResponseEntity.ok(comparisonService.compareScans(principal, projectId, baselineScanId, targetScanId));
    }
}
