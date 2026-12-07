package com.deployshield.artifact.service;

import com.deployshield.artifact.model.ArtifactSbomRecordEntity;
import com.deployshield.artifact.model.ArtifactScanJobEntity;
import com.deployshield.artifact.model.ContainerArtifactEntity;
import com.deployshield.artifact.repository.ArtifactSbomRecordRepository;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.config.StorageProperties;
import com.deployshield.sbom.SbomComponent;
import com.deployshield.sbom.SbomComponentRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class ArtifactSbomService {

    private final ArtifactSbomRecordRepository sbomRecordRepository;
    private final SbomComponentRepository sbomComponentRepository;
    private final StorageProperties storageProperties;
    private final ObjectMapper objectMapper;

    public ArtifactSbomService(
            ArtifactSbomRecordRepository sbomRecordRepository,
            SbomComponentRepository sbomComponentRepository,
            StorageProperties storageProperties,
            ObjectMapper objectMapper
    ) {
        this.sbomRecordRepository = sbomRecordRepository;
        this.sbomComponentRepository = sbomComponentRepository;
        this.storageProperties = storageProperties;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public ArtifactSbomRecordEntity persistFromImageSbom(
            ContainerArtifactEntity artifact,
            ArtifactScanJobEntity scanJob,
            Path sbomFile
    ) throws IOException {
        byte[] rawBytes = Files.readAllBytes(sbomFile);
        JsonNode root = objectMapper.readTree(rawBytes);
        String specVersion = root.path("specVersion").asText("1.6");

        List<Map<String, String>> summaryComponents = new ArrayList<>();
        Set<String> imageComponentKeys = new LinkedHashSet<>();
        JsonNode comps = root.path("components");
        if (comps.isArray()) {
            for (JsonNode c : comps) {
                String name = c.path("name").asText("");
                String version = c.path("version").asText("");
                String type = c.path("type").asText("library");
                String purl = c.path("purl").asText("");
                if (name.isBlank()) {
                    continue;
                }
                String key = (name + "@" + version).toLowerCase(Locale.ROOT);
                imageComponentKeys.add(key);
                if (summaryComponents.size() < 250) {
                    Map<String, String> row = new LinkedHashMap<>();
                    row.put("name", name);
                    row.put("version", version);
                    row.put("type", type);
                    if (!purl.isBlank()) {
                        row.put("purl", purl);
                    }
                    summaryComponents.add(row);
                }
            }
        }

        Path permanentDir = Path.of(storageProperties.root()).toAbsolutePath().normalize()
                .resolve("artifacts")
                .resolve(artifact.getOrganizationId().toString())
                .resolve(artifact.getProjectId().toString())
                .resolve(artifact.getId().toString());
        Files.createDirectories(permanentDir);
        String relKey = "artifacts/" + artifact.getOrganizationId() + "/" + artifact.getProjectId()
                + "/" + artifact.getId() + "/image-sbom-" + scanJob.getId() + ".cdx.json";
        Path targetFile = Path.of(storageProperties.root()).toAbsolutePath().normalize().resolve(relKey);
        Files.write(targetFile, rawBytes);

        String sourceDiffJson = computeSourceDiffJson(artifact.getSourceScanId(), imageComponentKeys);

        ArtifactSbomRecordEntity record = new ArtifactSbomRecordEntity();
        record.setOrganizationId(artifact.getOrganizationId());
        record.setProjectId(artifact.getProjectId());
        record.setArtifactId(artifact.getId());
        record.setArtifactScanId(scanJob.getId());
        record.setSourceScanId(artifact.getSourceScanId());
        record.setFormat("CYCLONEDX");
        record.setSpecVersion(specVersion);
        record.setComponentCount(comps.isArray() ? comps.size() : 0);
        record.setSha256Digest(sha256Hex(rawBytes));
        record.setStorageKey(relKey);
        record.setComponentsSummaryJson(objectMapper.writeValueAsString(summaryComponents));
        record.setSourceDiffJson(sourceDiffJson);
        return sbomRecordRepository.saveAndFlush(record);
    }

    @Transactional(readOnly = true)
    public byte[] loadRawSbomBytes(UUID organizationId, UUID artifactId) throws IOException {
        ArtifactSbomRecordEntity rec = sbomRecordRepository.findFirstByArtifactIdOrderByGeneratedAtDesc(artifactId)
                .filter(r -> r.getOrganizationId().equals(organizationId))
                .orElseThrow(() -> new ResourceNotFoundException("Container image SBOM not found."));
        Path root = Path.of(storageProperties.root()).toAbsolutePath().normalize();
        Path file = root.resolve(rec.getStorageKey()).normalize();
        if (!file.startsWith(root) || !Files.isRegularFile(file)) {
            throw new ResourceNotFoundException("Stored container image SBOM artifact file not found.");
        }
        return Files.readAllBytes(file);
    }

    private String computeSourceDiffJson(UUID sourceScanId, Set<String> imageComponents) throws IOException {
        Map<String, Object> diff = new LinkedHashMap<>();
        if (sourceScanId == null) {
            diff.put("sourceScanLinked", false);
            diff.put("sourceComponentCount", 0);
            diff.put("imageComponentCount", imageComponents.size());
            diff.put("imageOnlyCount", imageComponents.size());
            diff.put("sharedCount", 0);
            diff.put("sourceOnlyCount", 0);
            return objectMapper.writeValueAsString(diff);
        }
        List<SbomComponent> srcComps = sbomComponentRepository.findAllByScanIdOrderByNameAsc(sourceScanId);
        Set<String> srcKeys = new LinkedHashSet<>();
        for (SbomComponent c : srcComps) {
            srcKeys.add((c.getName() + "@" + c.getVersion()).toLowerCase(Locale.ROOT));
        }
        Set<String> shared = new LinkedHashSet<>(imageComponents);
        shared.retainAll(srcKeys);

        Set<String> imageOnly = new LinkedHashSet<>(imageComponents);
        imageOnly.removeAll(srcKeys);

        Set<String> sourceOnly = new LinkedHashSet<>(srcKeys);
        sourceOnly.removeAll(imageComponents);

        diff.put("sourceScanLinked", true);
        diff.put("sourceComponentCount", srcKeys.size());
        diff.put("imageComponentCount", imageComponents.size());
        diff.put("sharedCount", shared.size());
        diff.put("imageOnlyCount", imageOnly.size());
        diff.put("sourceOnlyCount", sourceOnly.size());
        diff.put("imageOnlySample", imageOnly.stream().limit(25).toList());
        return objectMapper.writeValueAsString(diff);
    }

    private static String sha256Hex(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }
}
