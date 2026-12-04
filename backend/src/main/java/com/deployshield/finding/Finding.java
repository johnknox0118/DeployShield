package com.deployshield.finding;

import com.deployshield.common.BaseEntity;
import com.deployshield.common.Environment;
import com.deployshield.organization.Organization;
import com.deployshield.project.Project;
import com.deployshield.scanner.Scan;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "findings")
public class Finding extends BaseEntity {

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "organization_id", nullable = false)
    private Organization organization;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "scan_id", nullable = false)
    private Scan scan;

    @Column(name = "source_id")
    private UUID sourceId;

    @Column(name = "title", nullable = false, length = 255)
    private String title;

    @Column(name = "description", columnDefinition = "TEXT")
    private String description;

    @Enumerated(EnumType.STRING)
    @Column(name = "type", nullable = false, length = 32)
    private FindingType type;

    @Enumerated(EnumType.STRING)
    @Column(name = "severity", nullable = false, length = 16)
    private Severity severity;

    @Column(name = "original_severity", length = 24)
    private String originalSeverity;

    @Column(name = "source", nullable = false, length = 80)
    private String source;

    @Column(name = "scanner_name", nullable = false, length = 64)
    private String scannerName;

    @Column(name = "scanner_version", length = 64)
    private String scannerVersion;

    @Column(name = "rule_id", length = 120)
    private String ruleId;

    @Column(name = "resource", length = 512)
    private String resource;

    @Column(name = "file_path", length = 512)
    private String filePath;

    @Column(name = "line_start")
    private Integer lineStart;

    @Column(name = "line_end")
    private Integer lineEnd;

    @Column(name = "cve", length = 64)
    private String cve;

    @Column(name = "policy_code", length = 64)
    private String policyCode;

    @Column(name = "package_name", length = 180)
    private String packageName;

    @Column(name = "installed_version", length = 160)
    private String installedVersion;

    @Column(name = "fixed_version", length = 160)
    private String fixedVersion;

    @Column(name = "context_score")
    private Integer contextScore;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 24)
    private FindingStatus status = FindingStatus.OPEN;

    @Column(name = "fix_available", nullable = false)
    private boolean fixAvailable;

    @Column(name = "first_seen_at", nullable = false)
    private Instant firstSeenAt;

    @Column(name = "last_seen_at", nullable = false)
    private Instant lastSeenAt;

    @Enumerated(EnumType.STRING)
    @Column(name = "environment", length = 24)
    private Environment environment;

    @Column(name = "evidence", columnDefinition = "TEXT")
    private String evidence;

    @Column(name = "remediation", columnDefinition = "TEXT")
    private String remediation;

    @Column(name = "reference_urls_json", columnDefinition = "TEXT")
    private String referenceUrlsJson;

    @Column(name = "confidence_note", length = 300)
    private String confidenceNote;

    @Column(name = "fingerprint", nullable = false, length = 64)
    private String fingerprint;

    @Column(name = "comparison_key", length = 64)
    private String comparisonKey;

    @Column(name = "purl", length = 512)
    private String purl;

    @Column(name = "affected_version_range", length = 255)
    private String affectedVersionRange;

    @Column(name = "cvss_version", length = 16)
    private String cvssVersion;

    @Column(name = "cvss_base_score", precision = 4, scale = 1)
    private BigDecimal cvssBaseScore;

    @Column(name = "cvss_vector", length = 160)
    private String cvssVector;

    @Column(name = "cvss_authority", length = 80)
    private String cvssAuthority;

    @Column(name = "cwe_ids_json", columnDefinition = "TEXT")
    private String cweIdsJson;

    @Column(name = "vuln_aliases_json", columnDefinition = "TEXT")
    private String vulnAliasesJson;

    @Column(name = "fix_state", length = 32)
    private String fixState;

    @Column(name = "advisory_status", length = 32)
    private String advisoryStatus;

    protected Finding() {
    }

    public Finding(
            Organization organization,
            Project project,
            Scan scan,
            UUID sourceId,
            String title,
            String description,
            FindingType type,
            Severity severity,
            String originalSeverity,
            String source,
            String scannerName,
            String scannerVersion,
            String ruleId,
            String resource,
            String filePath,
            Integer lineStart,
            Integer lineEnd,
            String cve,
            String policyCode,
            String packageName,
            String installedVersion,
            String fixedVersion,
            boolean fixAvailable,
            Instant firstSeenAt,
            Instant lastSeenAt,
            Environment environment,
            String evidence,
            String remediation,
            String referenceUrlsJson,
            String confidenceNote,
            String fingerprint
    ) {
        this.organization = organization;
        this.project = project;
        this.scan = scan;
        this.sourceId = sourceId;
        this.title = title;
        this.description = description;
        this.type = type;
        this.severity = severity;
        this.originalSeverity = originalSeverity;
        this.source = source;
        this.scannerName = scannerName;
        this.scannerVersion = scannerVersion;
        this.ruleId = ruleId;
        this.resource = resource;
        this.filePath = filePath;
        this.lineStart = lineStart;
        this.lineEnd = lineEnd;
        this.cve = cve;
        this.policyCode = policyCode;
        this.packageName = packageName;
        this.installedVersion = installedVersion;
        this.fixedVersion = fixedVersion;
        this.fixAvailable = fixAvailable;
        this.firstSeenAt = firstSeenAt;
        this.lastSeenAt = lastSeenAt;
        this.environment = environment;
        this.evidence = evidence;
        this.remediation = remediation;
        this.referenceUrlsJson = referenceUrlsJson;
        this.confidenceNote = confidenceNote;
        this.fingerprint = fingerprint;
        this.status = FindingStatus.OPEN;
    }

    public Organization getOrganization() {
        return organization;
    }

    public UUID getOrganizationId() {
        return organization.getId();
    }

    public Project getProject() {
        return project;
    }

    public UUID getProjectId() {
        return project.getId();
    }

    public Scan getScan() {
        return scan;
    }

    public UUID getScanId() {
        return scan.getId();
    }

    public UUID getSourceId() {
        return sourceId;
    }

    public String getTitle() {
        return title;
    }

    public String getDescription() {
        return description;
    }

    public FindingType getType() {
        return type;
    }

    public Severity getSeverity() {
        return severity;
    }

    public String getOriginalSeverity() {
        return originalSeverity;
    }

    public String getSource() {
        return source;
    }

    public String getScannerName() {
        return scannerName;
    }

    public String getScannerVersion() {
        return scannerVersion;
    }

    public String getRuleId() {
        return ruleId;
    }

    public String getResource() {
        return resource;
    }

    public String getFilePath() {
        return filePath;
    }

    public Integer getLineStart() {
        return lineStart;
    }

    public Integer getLineEnd() {
        return lineEnd;
    }

    public String getCve() {
        return cve;
    }

    public String getPolicyCode() {
        return policyCode;
    }

    public String getPackageName() {
        return packageName;
    }

    public String getInstalledVersion() {
        return installedVersion;
    }

    public String getFixedVersion() {
        return fixedVersion;
    }

    public Integer getContextScore() {
        return contextScore;
    }

    public void setContextScore(Integer contextScore) {
        this.contextScore = contextScore;
    }

    public FindingStatus getStatus() {
        return status;
    }

    public void setStatus(FindingStatus status) {
        this.status = status;
    }

    public boolean isFixAvailable() {
        return fixAvailable;
    }

    public Instant getFirstSeenAt() {
        return firstSeenAt;
    }

    public void setFirstSeenAt(Instant firstSeenAt) {
        this.firstSeenAt = firstSeenAt;
    }

    public Instant getLastSeenAt() {
        return lastSeenAt;
    }

    public Environment getEnvironment() {
        return environment;
    }

    public String getEvidence() {
        return evidence;
    }

    public String getRemediation() {
        return remediation;
    }

    public String getReferenceUrlsJson() {
        return referenceUrlsJson;
    }

    public String getConfidenceNote() {
        return confidenceNote;
    }

    public String getFingerprint() {
        return fingerprint;
    }

    public String getComparisonKey() {
        return comparisonKey;
    }

    public void setComparisonKey(String comparisonKey) {
        this.comparisonKey = comparisonKey;
    }

    public String getPurl() {
        return purl;
    }

    public void setPurl(String purl) {
        this.purl = purl;
    }

    public String getAffectedVersionRange() {
        return affectedVersionRange;
    }

    public void setAffectedVersionRange(String affectedVersionRange) {
        this.affectedVersionRange = affectedVersionRange;
    }

    public String getCvssVersion() {
        return cvssVersion;
    }

    public void setCvssVersion(String cvssVersion) {
        this.cvssVersion = cvssVersion;
    }

    public BigDecimal getCvssBaseScore() {
        return cvssBaseScore;
    }

    public void setCvssBaseScore(BigDecimal cvssBaseScore) {
        this.cvssBaseScore = cvssBaseScore;
    }

    public String getCvssVector() {
        return cvssVector;
    }

    public void setCvssVector(String cvssVector) {
        this.cvssVector = cvssVector;
    }

    public String getCvssAuthority() {
        return cvssAuthority;
    }

    public void setCvssAuthority(String cvssAuthority) {
        this.cvssAuthority = cvssAuthority;
    }

    public String getCweIdsJson() {
        return cweIdsJson;
    }

    public void setCweIdsJson(String cweIdsJson) {
        this.cweIdsJson = cweIdsJson;
    }

    public String getVulnAliasesJson() {
        return vulnAliasesJson;
    }

    public void setVulnAliasesJson(String vulnAliasesJson) {
        this.vulnAliasesJson = vulnAliasesJson;
    }

    public String getFixState() {
        return fixState;
    }

    public void setFixState(String fixState) {
        this.fixState = fixState;
    }

    public String getAdvisoryStatus() {
        return advisoryStatus;
    }

    public void setAdvisoryStatus(String advisoryStatus) {
        this.advisoryStatus = advisoryStatus;
    }
}
