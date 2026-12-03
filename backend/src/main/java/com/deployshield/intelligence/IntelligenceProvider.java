package com.deployshield.intelligence;

import java.util.Collection;

public interface IntelligenceProvider {

    String providerKey();

    String displayName();

    String attributionNotice();

    SyncOutcome syncCatalogOrCves(Collection<String> cveIds);

    record SyncOutcome(boolean success, int recordsUpdated, String providerVersion, String errorMessage) {
    }
}
