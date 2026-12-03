package com.deployshield.project;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ConflictException;
import com.deployshield.common.Environment;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.deployment.GateResult;
import com.deployshield.scanner.ScanLifecycleState;
import com.deployshield.scanner.ScanRepository;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class ProjectService {

    private static final DateTimeFormatter DATE_FMT = DateTimeFormatter.ISO_LOCAL_DATE.withZone(ZoneOffset.UTC);

    private final ProjectRepository projectRepository;
    private final ProjectSourceRepository projectSourceRepository;
    private final SourceFileRepository sourceFileRepository;
    private final ScanRepository scanRepository;
    private final UserRepository userRepository;
    private final SourceStorageService storageService;
    private final AuditService auditService;
    private final TransactionTemplate transactionTemplate;

    public ProjectService(
            ProjectRepository projectRepository,
            ProjectSourceRepository projectSourceRepository,
            SourceFileRepository sourceFileRepository,
            ScanRepository scanRepository,
            UserRepository userRepository,
            SourceStorageService storageService,
            AuditService auditService,
            PlatformTransactionManager transactionManager
    ) {
        this.projectRepository = projectRepository;
        this.projectSourceRepository = projectSourceRepository;
        this.sourceFileRepository = sourceFileRepository;
        this.scanRepository = scanRepository;
        this.userRepository = userRepository;
        this.storageService = storageService;
        this.auditService = auditService;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
    }

    @Transactional(readOnly = true)
    public PagedResult<ProjectDto> listProjects(
            DeployShieldPrincipal principal,
            String search,
            Environment environment,
            GateResult gate,
            ProjectStatus status,
            Integer page,
            Integer size
    ) {
        List<Project> all = projectRepository.findAllByOrganizationIdOrderByUpdatedAtDesc(principal.getOrganizationId());
        String q = (search == null || search.isBlank()) ? null : search.trim().toLowerCase(Locale.ROOT);

        List<Project> filtered = all.stream()
                .filter(p -> q == null
                        || p.getName().toLowerCase(Locale.ROOT).contains(q)
                        || p.getTechnology().toLowerCase(Locale.ROOT).contains(q)
                        || (p.getDescription() != null && p.getDescription().toLowerCase(Locale.ROOT).contains(q)))
                .filter(p -> environment == null || p.getEnvironment() == environment)
                .filter(p -> gate == null || p.getGateResult() == gate)
                .filter(p -> status == null || p.getStatus() == status)
                .sorted(Comparator.comparing(Project::getUpdatedAt).reversed())
                .toList();

        long total = filtered.size();
        List<Project> slice = paginate(filtered, page, size);
        List<ProjectDto> dtos = slice.stream().map(this::toDto).toList();
        return new PagedResult<>(dtos, total);
    }

    @Transactional(readOnly = true)
    public ProjectDto getProject(DeployShieldPrincipal principal, UUID projectId) {
        Project project = findOwnedProject(principal.getOrganizationId(), projectId);
        return toDto(project);
    }

    public ProjectDto createProject(DeployShieldPrincipal principal, CreateProjectRequest req, String clientIp) {
        String trimmedName = req.name().trim();
        String trimmedDesc = normalizeDescription(req.description());
        String trimmedTech = req.technology().trim();

        ProjectDto created = transactionTemplate.execute(status -> {
            User actor = userRepository.findByIdAndOrganizationId(principal.getUserId(), principal.getOrganizationId())
                    .orElseThrow(() -> new ResourceNotFoundException("Authenticated user not found."));
            if (projectRepository.existsByOrganizationIdAndNameIgnoreCase(principal.getOrganizationId(), trimmedName)) {
                throw new ConflictException("PROJECT_NAME_EXISTS", "A project with this name already exists in your organization.");
            }
            Project saved = projectRepository.save(new Project(
                    actor.getOrganization(),
                    actor,
                    trimmedName,
                    trimmedDesc,
                    req.environment(),
                    req.repoType(),
                    trimmedTech
            ));
            return toDto(saved);
        });
        if (created == null) {
            throw new IllegalStateException("Project persistence failed");
        }

        auditService.record(
                principal.getOrganizationId(),
                principal.getUserId(),
                principal.getEmail(),
                UUID.fromString(created.id()),
                "PROJECT_CREATED",
                "/api/v1/projects/" + created.id(),
                created.name(),
                AuditResult.SUCCESS,
                clientIp,
                Map.of("environment", created.environment().getLabel(), "repoType", created.repoType().getLabel())
        );
        return created;
    }

    public ProjectDto updateProject(
            DeployShieldPrincipal principal,
            UUID projectId,
            UpdateProjectRequest req,
            String clientIp
    ) {
        Map<String, Object> changes = new LinkedHashMap<>();
        ProjectDto updated = transactionTemplate.execute(status -> {
            Project project = findOwnedProject(principal.getOrganizationId(), projectId);
            if (req.name() != null) {
                String nextName = req.name().trim();
                if (nextName.length() < 2) {
                    throw new BadRequestException("VALIDATION_ERROR", "Project name must be at least 2 characters.");
                }
                if (projectRepository.existsByOrganizationIdAndNameIgnoreCaseAndIdNot(
                        principal.getOrganizationId(), nextName, projectId)) {
                    throw new ConflictException("PROJECT_NAME_EXISTS", "A project with this name already exists in your organization.");
                }
                if (!nextName.equals(project.getName())) {
                    changes.put("name", nextName);
                    project.setName(nextName);
                }
            }
            if (req.description() != null) {
                String nextDesc = normalizeDescription(req.description());
                project.setDescription(nextDesc);
                changes.put("descriptionUpdated", true);
            }
            if (req.environment() != null && req.environment() != project.getEnvironment()) {
                project.setEnvironment(req.environment());
                changes.put("environment", req.environment().getLabel());
            }
            if (req.technology() != null) {
                String nextTech = req.technology().trim();
                if (nextTech.isEmpty()) {
                    throw new BadRequestException("VALIDATION_ERROR", "Technology is required.");
                }
                project.setTechnology(nextTech);
                changes.put("technology", nextTech);
            }
            if (req.status() != null && req.status() != project.getStatus()) {
                project.setStatus(req.status());
                changes.put("status", req.status().getLabel());
            }
            Project saved = projectRepository.saveAndFlush(project);
            return toDto(saved);
        });
        if (updated == null) {
            throw new IllegalStateException("Project update failed");
        }

        auditService.record(
                principal.getOrganizationId(),
                principal.getUserId(),
                principal.getEmail(),
                projectId,
                "PROJECT_UPDATED",
                "/api/v1/projects/" + projectId,
                updated.name(),
                AuditResult.SUCCESS,
                clientIp,
                changes
        );
        return updated;
    }

    public void deleteProject(DeployShieldPrincipal principal, UUID projectId, String clientIp) {
        String projectName = transactionTemplate.execute(status -> {
            Project project = findOwnedProject(principal.getOrganizationId(), projectId);
            boolean busy = projectSourceRepository.existsByProjectIdAndLifecycleStateIn(
                    projectId,
                    List.of(SourceLifecycleState.PENDING, SourceLifecycleState.PROCESSING)
            );
            if (busy) {
                throw new ConflictException(
                        "SOURCE_PROCESSING",
                        "Cannot delete project while a source import is in progress."
                );
            }
            if (scanRepository.existsByProjectIdAndLifecycleStateIn(
                    projectId,
                    List.of(ScanLifecycleState.QUEUED, ScanLifecycleState.RUNNING))) {
                throw new ConflictException(
                        "SCAN_IN_PROGRESS",
                        "Cannot delete project while a security scan is queued or running."
                );
            }
            String name = project.getName();
            projectRepository.delete(project);
            projectRepository.flush();
            return name;
        });

        storageService.deleteProjectStorage(principal.getOrganizationId(), projectId);

        auditService.record(
                principal.getOrganizationId(),
                principal.getUserId(),
                principal.getEmail(),
                projectId,
                "PROJECT_DELETED",
                "/api/v1/projects/" + projectId,
                projectName,
                AuditResult.SUCCESS,
                clientIp,
                Map.of("deleted", true)
        );
    }

    @Transactional(readOnly = true)
    public List<ProjectSourceDto> listSources(DeployShieldPrincipal principal, UUID projectId) {
        findOwnedProject(principal.getOrganizationId(), projectId);
        return projectSourceRepository.findAllByProjectIdOrderByCreatedAtDesc(projectId)
                .stream()
                .map(ProjectSourceDto::from)
                .toList();
    }

    @Transactional(readOnly = true)
    public ProjectSourceDto getSource(DeployShieldPrincipal principal, UUID projectId, UUID sourceId) {
        ProjectSource source = projectSourceRepository.findOwnedSource(sourceId, projectId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Project source not found."));
        return ProjectSourceDto.from(source);
    }

    @Transactional(readOnly = true)
    public List<SourceFileDto> listSourceFiles(
            DeployShieldPrincipal principal,
            UUID projectId,
            UUID sourceId,
            SourceFileCategory category
    ) {
        ProjectSource source = projectSourceRepository.findOwnedSource(sourceId, projectId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Project source not found."));
        List<SourceFile> files = category == null
                ? sourceFileRepository.findAllBySourceIdAndProjectIdOrderByRelativePathAsc(source.getId(), projectId)
                : sourceFileRepository.findAllBySourceIdAndProjectIdAndCategoryOrderByRelativePathAsc(
                        source.getId(), projectId, category);
        return files.stream().map(SourceFileDto::from).toList();
    }

    public void deleteSource(DeployShieldPrincipal principal, UUID projectId, UUID sourceId, String clientIp) {
        record DeletedSourceInfo(String projectName, String label, String type) {}

        DeletedSourceInfo info = transactionTemplate.execute(status -> {
            ProjectSource source = projectSourceRepository.findOwnedSource(sourceId, projectId, principal.getOrganizationId())
                    .orElseThrow(() -> new ResourceNotFoundException("Project source not found."));
            if (source.getLifecycleState() == SourceLifecycleState.PROCESSING
                    || source.getLifecycleState() == SourceLifecycleState.PENDING) {
                throw new ConflictException(
                        "SOURCE_PROCESSING",
                        "Cannot delete source while ingestion is in progress."
                );
            }
            if (source.getLifecycleState() == SourceLifecycleState.DELETING) {
                throw new ConflictException("SOURCE_DELETING", "Source deletion is already in progress.");
            }
            if (scanRepository.existsBySourceIdAndLifecycleStateIn(
                    sourceId,
                    List.of(ScanLifecycleState.QUEUED, ScanLifecycleState.RUNNING))) {
                throw new ConflictException(
                        "SCAN_IN_PROGRESS",
                        "Cannot delete source while an active security scan is queued or running."
                );
            }
            source.setLifecycleState(SourceLifecycleState.DELETING);
            projectSourceRepository.saveAndFlush(source);

            String pName = source.getProject().getName();
            String label = source.getLabel();
            String type = source.getType().name();
            projectSourceRepository.delete(source);
            projectSourceRepository.flush();
            return new DeletedSourceInfo(pName, label, type);
        });

        storageService.deleteSourceStorage(principal.getOrganizationId(), projectId, sourceId);

        if (info != null) {
            auditService.record(
                    principal.getOrganizationId(),
                    principal.getUserId(),
                    principal.getEmail(),
                    sourceId,
                    "SOURCE_DELETED",
                    "/api/v1/projects/" + projectId + "/sources/" + sourceId,
                    info.projectName(),
                    AuditResult.SUCCESS,
                    clientIp,
                    Map.of("type", info.type(), "label", info.label())
            );
        }
    }

    public Project findOwnedProject(UUID organizationId, UUID projectId) {
        return projectRepository.findByIdAndOrganizationId(projectId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
    }

    private ProjectDto toDto(Project p) {
        long sourceCount = projectSourceRepository.countByProjectId(p.getId());
        return new ProjectDto(
                p.getId().toString(),
                p.getName(),
                p.getDescription(),
                p.getEnvironment(),
                p.getRepoType(),
                p.getTechnology(),
                p.getLatestScanAt() != null ? DATE_FMT.format(p.getLatestScanAt()) : null,
                p.getRiskScore(),
                p.getCriticalCount(),
                p.getHighCount(),
                p.getMediumCount(),
                p.getLowCount(),
                p.getGateResult(),
                DATE_FMT.format(p.getUpdatedAt()),
                p.getStatus(),
                sourceCount
        );
    }

    private static String normalizeDescription(String desc) {
        if (desc == null) {
            return null;
        }
        String trimmed = desc.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private static <T> List<T> paginate(List<T> items, Integer page, Integer size) {
        if (page == null && size == null) {
            return items;
        }
        int safePage = Math.max(0, page != null ? page : 0);
        int safeSize = Math.min(100, Math.max(1, size != null ? size : 25));
        int from = safePage * safeSize;
        if (from >= items.size()) {
            return List.of();
        }
        int to = Math.min(items.size(), from + safeSize);
        return items.subList(from, to);
    }

    public record PagedResult<T>(List<T> items, long totalCount) {
    }
}
