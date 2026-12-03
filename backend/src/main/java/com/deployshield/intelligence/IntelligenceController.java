package com.deployshield.intelligence;

import com.deployshield.auth.DeployShieldPrincipal;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import java.util.List;
import java.util.UUID;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1")
@Tag(name = "Vulnerability Intelligence", description = "CVE, CVSS, FIRST EPSS, CISA KEV, and OSV enrichment & sync governance")
public class IntelligenceController {

    private final VulnerabilityIntelligenceService intelligenceService;
    private final IntelligenceHealthService healthService;
    private final IntelligenceSyncService syncService;

    public IntelligenceController(
            VulnerabilityIntelligenceService intelligenceService,
            IntelligenceHealthService healthService,
            IntelligenceSyncService syncService
    ) {
        this.intelligenceService = intelligenceService;
        this.healthService = healthService;
        this.syncService = syncService;
    }

    @GetMapping("/findings/{findingId}/intelligence")
    @Operation(summary = "Get multi-provider vulnerability intelligence details for a finding")
    public ResponseEntity<FindingIntelligenceDto> getFindingIntelligence(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID findingId
    ) {
        return ResponseEntity.ok(intelligenceService.getFindingIntelligence(principal, findingId));
    }

    @GetMapping("/intelligence/providers")
    @Operation(summary = "Get sanitized vulnerability intelligence provider availability and freshness")
    public ResponseEntity<List<IntelligenceHealthDto>> listProviderStatus() {
        return ResponseEntity.ok(healthService.getProviderHealthList());
    }

    @GetMapping("/admin/intelligence-health")
    @PreAuthorize("hasRole('ADMINISTRATOR')")
    @Operation(summary = "Get administrator view of intelligence providers and cache freshness")
    public ResponseEntity<List<IntelligenceHealthDto>> adminProviderHealth() {
        return ResponseEntity.ok(healthService.getProviderHealthList());
    }

    @GetMapping("/admin/intelligence/history")
    @PreAuthorize("hasRole('ADMINISTRATOR')")
    @Operation(summary = "List recent vulnerability intelligence synchronization runs")
    public ResponseEntity<List<IntelligenceSyncHistoryEntity>> syncHistory() {
        return ResponseEntity.ok(healthService.recentSyncHistory());
    }

    @PostMapping("/admin/intelligence/sync")
    @PreAuthorize("hasRole('ADMINISTRATOR')")
    @Operation(summary = "Trigger controlled manual synchronization of public intelligence feeds")
    public ResponseEntity<List<IntelligenceHealthDto>> triggerSync(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @RequestParam(required = false) String provider,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(syncService.triggerManualSync(principal, provider, request.getRemoteAddr()));
    }
}
