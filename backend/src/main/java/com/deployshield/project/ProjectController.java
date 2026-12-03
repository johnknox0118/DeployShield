package com.deployshield.project;

import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.Environment;
import com.deployshield.deployment.GateResult;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/projects")
@Tag(name = "Projects", description = "Organization-scoped project management and source inventory")
public class ProjectController {

    private final ProjectService projectService;

    public ProjectController(ProjectService projectService) {
        this.projectService = projectService;
    }

    @GetMapping
    @Operation(summary = "List projects belonging to the authenticated user's organization")
    public ResponseEntity<List<ProjectDto>> list(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @RequestParam(required = false) String search,
            @RequestParam(required = false) String environment,
            @RequestParam(required = false) GateResult gate,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) Integer page,
            @RequestParam(required = false) Integer size
    ) {
        Environment envFilter = environment != null && !environment.isBlank()
                ? Environment.fromValue(environment)
                : null;
        ProjectStatus statusFilter = status != null && !status.isBlank()
                ? ProjectStatus.fromValue(status)
                : null;

        ProjectService.PagedResult<ProjectDto> result = projectService.listProjects(
                principal, search, envFilter, gate, statusFilter, page, size
        );
        return ResponseEntity.ok()
                .header("X-Total-Count", Long.toString(result.totalCount()))
                .body(result.items());
    }

    @PostMapping
    @PreAuthorize("hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Create a new project in the authenticated user's organization")
    public ResponseEntity<ProjectDto> create(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @Valid @RequestBody CreateProjectRequest requestBody,
            HttpServletRequest request
    ) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(projectService.createProject(principal, requestBody, request.getRemoteAddr()));
    }

    @GetMapping("/{projectId}")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Get project details by ID")
    public ResponseEntity<ProjectDto> get(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(projectService.getProject(principal, projectId));
    }

    @PatchMapping("/{projectId}")
    @PreAuthorize("hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR') and @projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Update project metadata or archive status")
    public ResponseEntity<ProjectDto> update(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @Valid @RequestBody UpdateProjectRequest requestBody,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(projectService.updateProject(principal, projectId, requestBody, request.getRemoteAddr()));
    }

    @DeleteMapping("/{projectId}")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST','ADMINISTRATOR') and @projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Delete a project and its stored source artifacts")
    public ResponseEntity<Void> delete(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            HttpServletRequest request
    ) {
        projectService.deleteProject(principal, projectId, request.getRemoteAddr());
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/{projectId}/sources")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "List attached sources for a project")
    public ResponseEntity<List<ProjectSourceDto>> listSources(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(projectService.listSources(principal, projectId));
    }

    @GetMapping("/{projectId}/sources/{sourceId}")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Get a specific attached source for a project")
    public ResponseEntity<ProjectSourceDto> getSource(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @PathVariable UUID sourceId
    ) {
        return ResponseEntity.ok(projectService.getSource(principal, projectId, sourceId));
    }

    @GetMapping("/{projectId}/sources/{sourceId}/files")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "List classified static source files for an imported source")
    public ResponseEntity<List<SourceFileDto>> listSourceFiles(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @PathVariable UUID sourceId,
            @RequestParam(required = false) SourceFileCategory category
    ) {
        return ResponseEntity.ok(projectService.listSourceFiles(principal, projectId, sourceId, category));
    }

    @DeleteMapping("/{projectId}/sources/{sourceId}")
    @PreAuthorize("hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR') and @projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Delete an attached source and its stored files")
    public ResponseEntity<Void> deleteSource(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @PathVariable UUID sourceId,
            HttpServletRequest request
    ) {
        projectService.deleteSource(principal, projectId, sourceId, request.getRemoteAddr());
        return ResponseEntity.noContent().build();
    }
}
