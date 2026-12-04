package com.deployshield.graph;

import com.deployshield.auth.DeployShieldPrincipal;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import java.util.List;
import java.util.Map;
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
@Tag(name = "Security Relationship Graph", description = "Phase 6 evidence-based attack relationship graphs, potential path analysis, and snapshot comparisons")
public class GraphController {

    private final SecurityGraphService graphService;
    private final GraphComparisonService comparisonService;
    private final GraphAnalyticsService analyticsService;

    public GraphController(
            SecurityGraphService graphService,
            GraphComparisonService comparisonService,
            GraphAnalyticsService analyticsService
    ) {
        this.graphService = graphService;
        this.comparisonService = comparisonService;
        this.analyticsService = analyticsService;
    }

    @GetMapping("/projects/{projectId}/security-graph")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Get the latest immutable security relationship graph snapshot for a project")
    public ResponseEntity<GraphDtos.SecurityGraphResponseDto> getLatestProjectSecurityGraph(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @RequestParam(defaultValue = "500") int maxNodes
    ) {
        return ResponseEntity.ok(graphService.getLatestProjectGraph(principal.getOrganizationId(), projectId, maxNodes));
    }

    @GetMapping("/projects/{projectId}/graph")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Get legacy-compatible node/edge graph projection backed by the latest Phase 6 snapshot")
    public ResponseEntity<Map<String, Object>> getLegacyProjectGraph(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(graphService.getLegacyGraphDto(principal.getOrganizationId(), projectId));
    }

    @GetMapping("/scans/{scanId}/security-graph")
    @Operation(summary = "Get the latest security relationship graph snapshot generated for a scan")
    public ResponseEntity<GraphDtos.SecurityGraphResponseDto> getScanSecurityGraph(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID scanId,
            @RequestParam(defaultValue = "500") int maxNodes
    ) {
        return ResponseEntity.ok(graphService.getScanGraph(principal.getOrganizationId(), scanId, maxNodes));
    }

    @GetMapping("/projects/{projectId}/security-graphs")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "List immutable historical security graph snapshots for a project")
    public ResponseEntity<List<GraphDtos.SecurityGraphSnapshotSummaryDto>> listProjectSnapshots(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(graphService.listProjectSnapshots(principal.getOrganizationId(), projectId));
    }

    @GetMapping("/security-graphs/{graphId}")
    @Operation(summary = "Retrieve a specific immutable security graph snapshot by ID")
    public ResponseEntity<GraphDtos.SecurityGraphResponseDto> getSnapshotById(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID graphId,
            @RequestParam(defaultValue = "500") int maxNodes
    ) {
        return ResponseEntity.ok(graphService.getSnapshotById(principal.getOrganizationId(), graphId, maxNodes));
    }

    @GetMapping("/security-graphs/{graphId}/nodes/{nodeId}")
    @Operation(summary = "Inspect a graph node, incident relationships, and supporting evidence")
    public ResponseEntity<GraphDtos.NodeDetailResponseDto> getNodeDetail(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID graphId,
            @PathVariable UUID nodeId
    ) {
        return ResponseEntity.ok(graphService.getNodeDetail(principal.getOrganizationId(), graphId, nodeId));
    }

    @GetMapping("/security-graphs/{graphId}/edges/{edgeId}")
    @Operation(summary = "Inspect a directed relationship edge and its derivation evidence")
    public ResponseEntity<GraphDtos.EdgeDetailResponseDto> getEdgeDetail(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID graphId,
            @PathVariable UUID edgeId
    ) {
        return ResponseEntity.ok(graphService.getEdgeDetail(principal.getOrganizationId(), graphId, edgeId));
    }

    @GetMapping("/security-graphs/{graphId}/paths")
    @Operation(summary = "List bounded potential security paths for a graph snapshot ordered by path priority")
    public ResponseEntity<List<GraphDtos.PotentialSecurityPathDto>> listPaths(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID graphId,
            @RequestParam(required = false) String minTier,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size
    ) {
        return ResponseEntity.ok(graphService.listPaths(principal.getOrganizationId(), graphId, minTier, page, size));
    }

    @GetMapping("/security-graphs/{graphId}/paths/{pathId}")
    @Operation(summary = "Get full step-by-step details and rationale for a potential security path")
    public ResponseEntity<GraphDtos.PotentialSecurityPathDto> getPathDetail(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID graphId,
            @PathVariable UUID pathId
    ) {
        return ResponseEntity.ok(graphService.getPathDetail(principal.getOrganizationId(), graphId, pathId));
    }

    @GetMapping("/projects/{projectId}/security-graphs/compare")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Compare two immutable security graph snapshots within a project")
    public ResponseEntity<GraphDtos.GraphComparisonDto> compareGraphs(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @RequestParam UUID baselineGraphId,
            @RequestParam UUID targetGraphId
    ) {
        return ResponseEntity.ok(comparisonService.compare(
                principal.getOrganizationId(), projectId, baselineGraphId, targetGraphId
        ));
    }

    @GetMapping("/projects/{projectId}/security-graph/analytics")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Get security graph and path priority analytics for a project")
    public ResponseEntity<GraphDtos.GraphAnalyticsDto> getProjectGraphAnalytics(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(analyticsService.computeAnalytics(principal.getOrganizationId(), projectId));
    }

    @GetMapping("/security-graph/analytics")
    @Operation(summary = "Get organization-wide security graph and path priority analytics across latest snapshots")
    public ResponseEntity<GraphDtos.GraphAnalyticsDto> getOrganizationGraphAnalytics(
            @AuthenticationPrincipal DeployShieldPrincipal principal
    ) {
        return ResponseEntity.ok(analyticsService.computeAnalytics(principal.getOrganizationId(), null));
    }

    @PostMapping("/projects/{projectId}/security-graph/regenerate")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication) and hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Regenerate an immutable security relationship graph snapshot from the latest completed scan")
    public ResponseEntity<GraphDtos.SecurityGraphResponseDto> regenerateGraph(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(graphService.regenerateLatestGraph(principal, projectId, request.getRemoteAddr()));
    }
}
