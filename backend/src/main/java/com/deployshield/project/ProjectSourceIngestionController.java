package com.deployshield.project;

import com.deployshield.auth.DeployShieldPrincipal;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api/v1/projects/{projectId}")
@Tag(name = "Project Sources", description = "Secure ZIP archive upload and public HTTPS Git repository intake")
public class ProjectSourceIngestionController {

    private final ZipSourceIngestionService zipService;
    private final GitSourceIngestionService gitService;

    public ProjectSourceIngestionController(
            ZipSourceIngestionService zipService,
            GitSourceIngestionService gitService
    ) {
        this.zipService = zipService;
        this.gitService = gitService;
    }

    @PostMapping(value = "/uploads", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @PreAuthorize("hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR') and @projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Upload and validate a .zip archive source (multipart field 'file')")
    public ResponseEntity<ProjectSourceResponseDto> uploadZip(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @RequestParam("file") MultipartFile file,
            HttpServletRequest request
    ) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(zipService.ingestZip(principal, projectId, file, request.getRemoteAddr()));
    }

    @PostMapping("/repository")
    @PreAuthorize("hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR') and @projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Import a public HTTPS Git repository from an allowlisted host")
    public ResponseEntity<ProjectSourceResponseDto> connectRepository(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @Valid @RequestBody ConnectRepositoryRequest requestBody,
            HttpServletRequest request
    ) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(gitService.ingestRepository(principal, projectId, requestBody, request.getRemoteAddr()));
    }
}
