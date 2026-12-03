package com.deployshield.intelligence;

import java.util.Collection;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface KevCatalogEntryRepository extends JpaRepository<KevCatalogEntryEntity, String> {
    List<KevCatalogEntryEntity> findAllByCveIdIn(Collection<String> cveIds);
}
