package com.deployshield.risk;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ConflictException;
import com.deployshield.common.ResourceNotFoundException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Manages immutable baseline research risk profiles and authorized tenant custom profiles/versions.
 */
@Service
public class RiskProfileService {

    public static final String DEFAULT_PROFILE_KEY = "default-research-v1";
    public static final String ALGORITHM_VERSION = "dcrs-v1.0";

    private static final BigDecimal WEIGHT_SUM_TOLERANCE = new BigDecimal("0.005");

    private final RiskScoringProfileRepository profileRepository;
    private final RiskProfileVersionRepository versionRepository;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;

    public RiskProfileService(
            RiskScoringProfileRepository profileRepository,
            RiskProfileVersionRepository versionRepository,
            AuditService auditService,
            ObjectMapper objectMapper
    ) {
        this.profileRepository = profileRepository;
        this.versionRepository = versionRepository;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
    }

    @Transactional(readOnly = true)
    public RiskDtos.ParsedProfileConfig resolveActiveProfile(UUID organizationId, UUID requestedProfileVersionId) {
        if (requestedProfileVersionId != null) {
            RiskProfileVersionEntity ver = versionRepository.findById(requestedProfileVersionId)
                    .orElseThrow(() -> new ResourceNotFoundException("Risk profile version not found."));
            RiskScoringProfileEntity prof = profileRepository.findById(ver.getProfileId())
                    .filter(p -> p.getOrganizationId() == null || p.getOrganizationId().equals(organizationId))
                    .orElseThrow(() -> new ResourceNotFoundException("Risk profile not accessible for organization."));
            return toParsed(prof, ver);
        }

        // Prefer active custom org profile if one has an active version, else system default-research-v1
        List<RiskScoringProfileEntity> all = profileRepository.findAllAccessible(organizationId);
        for (RiskScoringProfileEntity prof : all) {
            if (!prof.isSystemBaseline() && prof.getActiveVersionId() != null) {
                var verOpt = versionRepository.findById(prof.getActiveVersionId());
                if (verOpt.isPresent() && verOpt.get().isActive()) {
                    return toParsed(prof, verOpt.get());
                }
            }
        }

        RiskScoringProfileEntity sys = profileRepository.findByProfileKeyAndOrganizationIdIsNull(DEFAULT_PROFILE_KEY)
                .orElseThrow(() -> new ResourceNotFoundException("Default research risk profile missing."));
        RiskProfileVersionEntity activeVer = versionRepository.findFirstByProfileIdAndActiveTrueOrderByVersionNumberDesc(sys.getId())
                .orElseThrow(() -> new ResourceNotFoundException("Active default research risk profile version missing."));
        return toParsed(sys, activeVer);
    }

    @Transactional(readOnly = true)
    public ResolvedVersionRef resolveActiveProfileRef(UUID organizationId) {
        List<RiskScoringProfileEntity> all = profileRepository.findAllAccessible(organizationId);
        for (RiskScoringProfileEntity prof : all) {
            if (!prof.isSystemBaseline() && prof.getActiveVersionId() != null) {
                var verOpt = versionRepository.findById(prof.getActiveVersionId());
                if (verOpt.isPresent() && verOpt.get().isActive()) {
                    return new ResolvedVersionRef(prof.getId(), verOpt.get().getId(), toParsed(prof, verOpt.get()));
                }
            }
        }
        RiskScoringProfileEntity sys = profileRepository.findByProfileKeyAndOrganizationIdIsNull(DEFAULT_PROFILE_KEY)
                .orElseThrow(() -> new ResourceNotFoundException("Default research risk profile missing."));
        RiskProfileVersionEntity activeVer = versionRepository.findFirstByProfileIdAndActiveTrueOrderByVersionNumberDesc(sys.getId())
                .orElseThrow(() -> new ResourceNotFoundException("Active default research risk profile version missing."));
        return new ResolvedVersionRef(sys.getId(), activeVer.getId(), toParsed(sys, activeVer));
    }

    public record ResolvedVersionRef(UUID profileId, UUID versionId, RiskDtos.ParsedProfileConfig config) {}

    @Transactional(readOnly = true)
    public List<RiskDtos.RiskProfileDto> listProfiles(UUID organizationId) {
        return profileRepository.findAllAccessible(organizationId).stream()
                .map(p -> toDto(p, versionRepository.findAllByProfileIdOrderByVersionNumberDesc(p.getId())))
                .toList();
    }

    @Transactional
    public RiskDtos.RiskProfileDto createOrUpdateCustomProfile(
            DeployShieldPrincipal principal,
            RiskDtos.CreateRiskProfileRequest req,
            String clientIp
    ) {
        String key = req.profileKey() == null ? "" : req.profileKey().trim().toLowerCase(Locale.ROOT);
        if (!key.matches("^[a-z0-9][a-z0-9-]{2,60}$")) {
            throw new BadRequestException("INVALID_PROFILE_KEY", "Profile key must match [a-z0-9-] (3-61 chars).");
        }
        if (DEFAULT_PROFILE_KEY.equals(key)) {
            throw new ConflictException("IMMUTABLE_BASELINE_PROFILE", "The default research baseline profile cannot be overwritten.");
        }
        if (req.name() == null || req.name().isBlank()) {
            throw new BadRequestException("INVALID_PROFILE_NAME", "Profile name is required.");
        }

        validateWeightsAndThresholds(req.weights(), req.thresholds(), req.minEvidenceCoverage());

        RiskScoringProfileEntity prof = profileRepository.findByProfileKeyAndOrganizationId(key, principal.getOrganizationId())
                .orElseGet(() -> profileRepository.save(new RiskScoringProfileEntity(
                        principal.getOrganizationId(), key, req.name().trim(), req.description(),
                        false, principal.getUserId())));
        prof.setName(req.name().trim());
        prof.setDescription(req.description());

        List<RiskProfileVersionEntity> existing = versionRepository.findAllByProfileIdOrderByVersionNumberDesc(prof.getId());
        for (RiskProfileVersionEntity old : existing) {
            if (old.isActive()) {
                old.setActive(false);
                versionRepository.save(old);
            }
        }
        int nextNum = existing.isEmpty() ? 1 : existing.get(0).getVersionNumber() + 1;

        RiskProfileVersionEntity defaultVer = resolveDefaultSystemVersion();
        BigDecimal minCov = req.minEvidenceCoverage() != null ? req.minEvidenceCoverage() : new BigDecimal("30.00");

        try {
            RiskProfileVersionEntity newVer = versionRepository.save(new RiskProfileVersionEntity(
                    prof.getId(),
                    nextNum,
                    nextNum + ".0.0",
                    ALGORITHM_VERSION,
                    objectMapper.writeValueAsString(req.weights()),
                    objectMapper.writeValueAsString(req.thresholds()),
                    defaultVer.getCategoryApplicabilityJson(),
                    minCov.setScale(2, RoundingMode.HALF_UP),
                    true,
                    false,
                    principal.getEmail(),
                    req.changeNote() != null ? req.changeNote().trim() : "Custom profile version " + nextNum
            ));
            prof.setActiveVersionId(newVer.getId());
            profileRepository.save(prof);

            auditService.record(principal.getOrganizationId(), principal.getUserId(), principal.getEmail(),
                    null, "RISK_PROFILE_SAVED", "/api/v1/admin/risk-profiles", key, AuditResult.SUCCESS, clientIp,
                    Map.of("profileKey", key, "version", newVer.getVersionLabel()));

            return toDto(prof, versionRepository.findAllByProfileIdOrderByVersionNumberDesc(prof.getId()));
        } catch (BadRequestException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new BadRequestException("INVALID_PROFILE_JSON", "Failed to serialize risk profile configuration.");
        }
    }

    @Transactional
    public RiskDtos.RiskProfileDto activateProfile(DeployShieldPrincipal principal, UUID profileId, String clientIp) {
        RiskScoringProfileEntity target = profileRepository.findById(profileId)
                .filter(p -> p.getOrganizationId() == null || p.getOrganizationId().equals(principal.getOrganizationId()))
                .orElseThrow(() -> new ResourceNotFoundException("Risk profile not found."));

        // Deactivate org custom profiles first
        for (RiskScoringProfileEntity prof : profileRepository.findAllAccessible(principal.getOrganizationId())) {
            if (!prof.isSystemBaseline()) {
                for (RiskProfileVersionEntity v : versionRepository.findAllByProfileIdOrderByVersionNumberDesc(prof.getId())) {
                    boolean shouldBeActive = prof.getId().equals(target.getId()) && v.getId().equals(prof.getActiveVersionId());
                    if (v.isActive() != shouldBeActive) {
                        v.setActive(shouldBeActive);
                        versionRepository.save(v);
                    }
                }
            }
        }

        auditService.record(principal.getOrganizationId(), principal.getUserId(), principal.getEmail(),
                null, "RISK_PROFILE_ACTIVATED", "/api/v1/admin/risk-profiles/" + profileId + "/activate",
                target.getProfileKey(), AuditResult.SUCCESS, clientIp, Map.of("profileKey", target.getProfileKey()));

        return toDto(target, versionRepository.findAllByProfileIdOrderByVersionNumberDesc(target.getId()));
    }

    public static void validateWeightsAndThresholds(
            Map<String, BigDecimal> weights,
            Map<String, Integer> thresholds,
            BigDecimal minEvidenceCoverage
    ) {
        if (weights == null || weights.isEmpty()) {
            throw new BadRequestException("INVALID_WEIGHTS", "Scoring factor weights are required.");
        }
        BigDecimal sum = BigDecimal.ZERO;
        for (RiskFactorKey key : RiskFactorKey.values()) {
            BigDecimal w = weights.get(key.name());
            if (w == null || w.compareTo(BigDecimal.ZERO) < 0 || w.compareTo(BigDecimal.ONE) > 0) {
                throw new BadRequestException("INVALID_WEIGHTS", "Weight for " + key.name() + " must be in [0, 1].");
            }
            sum = sum.add(w);
        }
        if (sum.subtract(BigDecimal.ONE).abs().compareTo(WEIGHT_SUM_TOLERANCE) > 0) {
            throw new BadRequestException("INVALID_WEIGHTS_SUM", "Scoring weights must sum to 1.00 (actual: " + sum + ").");
        }
        if (thresholds == null) {
            throw new BadRequestException("INVALID_THRESHOLDS", "Classification thresholds are required.");
        }
        int crit = thresholds.getOrDefault("CRITICAL", 80);
        int high = thresholds.getOrDefault("HIGH", 60);
        int med = thresholds.getOrDefault("MEDIUM", 40);
        int low = thresholds.getOrDefault("LOW", 20);
        if (!(crit > high && high > med && med > low && low > 0 && crit <= 100)) {
            throw new BadRequestException("INVALID_THRESHOLDS", "Thresholds must strictly decrease: 100 >= CRITICAL > HIGH > MEDIUM > LOW > 0.");
        }
        if (minEvidenceCoverage != null && (minEvidenceCoverage.compareTo(BigDecimal.ZERO) < 0 || minEvidenceCoverage.compareTo(BigDecimal.valueOf(100)) > 0)) {
            throw new BadRequestException("INVALID_MIN_COVERAGE", "minEvidenceCoverage must be within [0, 100].");
        }
    }

    private RiskProfileVersionEntity resolveDefaultSystemVersion() {
        RiskScoringProfileEntity sys = profileRepository.findByProfileKeyAndOrganizationIdIsNull(DEFAULT_PROFILE_KEY)
                .orElseThrow(() -> new ResourceNotFoundException("Default baseline missing."));
        return versionRepository.findFirstByProfileIdAndActiveTrueOrderByVersionNumberDesc(sys.getId()).orElseThrow();
    }

    private RiskDtos.ParsedProfileConfig toParsed(RiskScoringProfileEntity prof, RiskProfileVersionEntity ver) {
        try {
            Map<String, BigDecimal> rawW = objectMapper.readValue(ver.getWeightsJson(), new TypeReference<>() {});
            Map<RiskFactorKey, BigDecimal> weights = new EnumMap<>(RiskFactorKey.class);
            for (RiskFactorKey k : RiskFactorKey.values()) {
                weights.put(k, rawW.getOrDefault(k.name(), BigDecimal.ZERO));
            }
            Map<String, Integer> rawT = objectMapper.readValue(ver.getThresholdsJson(), new TypeReference<>() {});
            Map<RiskClassification, Integer> thresholds = new EnumMap<>(RiskClassification.class);
            thresholds.put(RiskClassification.CRITICAL, rawT.getOrDefault("CRITICAL", 80));
            thresholds.put(RiskClassification.HIGH, rawT.getOrDefault("HIGH", 60));
            thresholds.put(RiskClassification.MEDIUM, rawT.getOrDefault("MEDIUM", 40));
            thresholds.put(RiskClassification.LOW, rawT.getOrDefault("LOW", 20));
            thresholds.put(RiskClassification.MINIMAL, rawT.getOrDefault("MINIMAL", 0));

            Map<String, List<String>> rawApp = objectMapper.readValue(ver.getCategoryApplicabilityJson(), new TypeReference<>() {});
            Map<String, Set<RiskFactorKey>> app = new LinkedHashMap<>();
            rawApp.forEach((cat, keys) -> {
                Set<RiskFactorKey> set = new LinkedHashSet<>();
                for (String k : keys) set.add(RiskFactorKey.valueOf(k));
                app.put(cat, set);
            });

            return new RiskDtos.ParsedProfileConfig(
                    prof.getProfileKey(), ver.getVersionLabel(), ver.getAlgorithmVersion(),
                    weights, thresholds, app, ver.getMinEvidenceCoverage());
        } catch (Exception ex) {
            throw new IllegalStateException("Corrupt risk profile JSON for " + prof.getProfileKey(), ex);
        }
    }

    private RiskDtos.RiskProfileDto toDto(RiskScoringProfileEntity prof, List<RiskProfileVersionEntity> vers) {
        List<RiskDtos.RiskProfileVersionDto> vDtos = new ArrayList<>();
        String activeLabel = null;
        for (RiskProfileVersionEntity v : vers) {
            if (v.getId().equals(prof.getActiveVersionId())) {
                activeLabel = v.getVersionLabel();
            }
            Map<String, BigDecimal> w = Map.of();
            Map<String, Integer> t = Map.of();
            try {
                w = objectMapper.readValue(v.getWeightsJson(), new TypeReference<>() {});
                t = objectMapper.readValue(v.getThresholdsJson(), new TypeReference<>() {});
            } catch (Exception ignored) {}
            vDtos.add(new RiskDtos.RiskProfileVersionDto(
                    v.getId().toString(), v.getVersionNumber(), v.getVersionLabel(), v.getAlgorithmVersion(),
                    w, t, v.getMinEvidenceCoverage(), v.isActive(), v.isImmutableBaseline(),
                    v.getCreatedByEmail(), v.getChangeNote(), v.getCreatedAt().toString()));
        }
        return new RiskDtos.RiskProfileDto(
                prof.getId().toString(), prof.getProfileKey(), prof.getName(), prof.getDescription(),
                prof.isSystemBaseline(),
                prof.getActiveVersionId() != null ? prof.getActiveVersionId().toString() : null,
                activeLabel, vDtos);
    }
}
