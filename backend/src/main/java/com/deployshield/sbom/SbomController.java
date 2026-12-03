package com.deployshield.sbom;

import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.PagedResult;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.util.List;
import java.util.UUID;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/projects/{projectId}")
@Tag(name = "SBOM & Supply Chain", description = "CycloneDX SBOM artifacts, software component explorer, licenses, and dependency graphs")
public class SbomController {

    private final SbomService sbomService;

    public SbomController(SbomService sbomService) {
        this.sbomService = sbomService;
    }

    @GetMapping("/sbom")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Get the latest CycloneDX SBOM generated for a project")
    public ResponseEntity<SbomDto> getProjectSbom(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(sbomService.getLatestProjectSbom(principal, projectId));
    }

    @GetMapping("/sbom/artifacts")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "List historical CycloneDX SBOM artifacts for a project")
    public ResponseEntity<List<ComponentExplorerDtos.SbomArtifactSummaryDto>> listSbomArtifacts(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(sbomService.listProjectArtifacts(principal, projectId));
    }

    @GetMapping("/sbom/artifacts/{artifactId}/download")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Download authorized raw CycloneDX JSON SBOM artifact")
    public ResponseEntity<byte[]> downloadSbomArtifact(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @PathVariable UUID artifactId,
            HttpServletRequest request
    ) throws IOException {
        SbomService.DownloadedArtifact dl = sbomService.downloadArtifact(
                principal, projectId, artifactId, request.getRemoteAddr());
        HttpHeaders headers = new HttpHeaders();
        headers.setContentDisposition(ContentDisposition.attachment().filename(dl.filename()).build());
        headers.setContentType(MediaType.APPLICATION_JSON);
        return ResponseEntity.ok().headers(headers).body(dl.content());
    }

    @GetMapping("/components")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Search and filter project software components")
    public ResponseEntity<List<SbomComponentDto>> listComponents(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @RequestParam(required = false) String search,
            @RequestParam(required = false) String ecosystem,
            @RequestParam(required = false) String version,
            @RequestParam(required = false) Boolean vulnerableOnly,
            @RequestParam(required = false) String license,
            @RequestParam(required = false) String dependencyType,
            @RequestParam(required = false) Integer page,
            @RequestParam(required = false) Integer size
    ) {
        PagedResult<SbomComponentDto> res = sbomService.listComponents(
                principal, projectId, search, ecosystem, version, vulnerableOnly, license, dependencyType, page, size);
        return ResponseEntity.ok()
                .header("X-Total-Count", Long.toString(res.totalCount()))
                .body(res.items());
    }

    @GetMapping("/components/{componentId}")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Get software component details, correlated CVEs, hashes, and dependency path")
    public ResponseEntity<ComponentExplorerDtos.SbomComponentDetailDto> getComponentDetail(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @PathVariable UUID componentId
    ) {
        return ResponseEntity.ok(sbomService.getComponentDetail(principal, projectId, componentId));
    }

    @GetMapping("/dependency-graph")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Build cycle-safe CycloneDX software dependency graph for a project")
    public ResponseEntity<DependencyGraphDto> getDependencyGraph(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @RequestParam(defaultValue = "false") boolean onlyVulnerable,
            @RequestParam(required = false) String search,
            @RequestParam(defaultValue = "200") int maxNodes
    ) {
        return ResponseEntity.ok(sbomService.getDependencyGraph(principal, projectId, onlyVulnerable, search, maxNodes));
    }

    @GetMapping("/licenses")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Get software license distribution analytics for latest project SBOM")
    public ResponseEntity<ComponentExplorerDtos.LicenseInventoryDto> getLicenseInventory(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @RequestParam(required = false) String license
    ) {
        return ResponseEntity.ok(sbomService.getLicenseInventory(principal, projectId, license));
    }
}
