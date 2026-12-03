package com.deployshield.sbom;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "package_identities")
public class PackageIdentityEntity {

    @Id
    private UUID id;

    @Column(name = "canonical_key", nullable = false, unique = true, length = 512)
    private String canonicalKey;

    @Column(name = "purl", length = 512)
    private String purl;

    @Column(name = "ecosystem", nullable = false, length = 64)
    private String ecosystem;

    @Column(name = "namespace_name", length = 180)
    private String namespaceName;

    @Column(name = "package_name", nullable = false, length = 255)
    private String packageName;

    @Column(name = "package_version", nullable = false, length = 120)
    private String packageVersion;

    @Column(name = "qualifiers_json", columnDefinition = "TEXT")
    private String qualifiersJson;

    @Column(name = "identity_confidence", nullable = false, length = 24)
    private String identityConfidence;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected PackageIdentityEntity() {
    }

    public PackageIdentityEntity(
            String canonicalKey,
            String purl,
            String ecosystem,
            String namespaceName,
            String packageName,
            String packageVersion,
            String qualifiersJson,
            String identityConfidence
    ) {
        this.canonicalKey = canonicalKey;
        this.purl = purl;
        this.ecosystem = ecosystem;
        this.namespaceName = namespaceName;
        this.packageName = packageName;
        this.packageVersion = packageVersion;
        this.qualifiersJson = qualifiersJson;
        this.identityConfidence = identityConfidence;
    }

    @PrePersist
    void prePersist() {
        if (id == null) id = UUID.randomUUID();
        if (createdAt == null) createdAt = Instant.now();
    }

    public UUID getId() { return id; }
    public String getCanonicalKey() { return canonicalKey; }
    public String getPurl() { return purl; }
    public String getEcosystem() { return ecosystem; }
    public String getNamespaceName() { return namespaceName; }
    public String getPackageName() { return packageName; }
    public String getPackageVersion() { return packageVersion; }
    public String getQualifiersJson() { return qualifiersJson; }
    public String getIdentityConfidence() { return identityConfidence; }
}
