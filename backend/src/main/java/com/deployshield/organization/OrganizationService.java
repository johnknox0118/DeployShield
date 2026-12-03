package com.deployshield.organization;

import com.deployshield.config.AppProperties;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class OrganizationService {

    private final OrganizationRepository organizationRepository;
    private final AppProperties appProperties;

    public OrganizationService(OrganizationRepository organizationRepository, AppProperties appProperties) {
        this.organizationRepository = organizationRepository;
        this.appProperties = appProperties;
    }

    @Transactional
    public Organization getOrCreateDefaultOrganization() {
        String slug = appProperties.defaultOrganizationSlug();
        return organizationRepository.findBySlug(slug)
                .orElseGet(() -> organizationRepository.save(
                        new Organization(appProperties.defaultOrganizationName(), slug)
                ));
    }

    /**
     * Allocates a dedicated tenant organization for each self-registered public user
     * so unrelated registrants cannot view or mutate existing organization data.
     */
    @Transactional
    public Organization createTenantOrganizationForUser(String displayName) {
        String base = (displayName == null || displayName.isBlank()) ? "Workspace" : displayName.trim();
        String orgName = base + " Workspace";
        if (orgName.length() > 120) {
            orgName = orgName.substring(0, 120);
        }
        String slug = "org-" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
        return organizationRepository.save(new Organization(orgName, slug));
    }
}
