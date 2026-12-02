package com.deployshield.organization;

import com.deployshield.config.AppProperties;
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
}
