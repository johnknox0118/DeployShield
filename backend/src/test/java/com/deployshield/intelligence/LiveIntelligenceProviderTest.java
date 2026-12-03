package com.deployshield.intelligence;

import static org.assertj.core.api.Assertions.assertThat;

import com.deployshield.config.IntelligenceProperties;
import com.deployshield.config.StorageProperties;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mockito;

/**
 * Live external provider smoke check against public HTTPS feeds (FIRST EPSS, CISA KEV, OSV.dev, NIST NVD).
 * Excluded from offline CI runs; execute explicitly with: ./mvnw.cmd test -Dgroups=live-intel
 */
@Tag("live-intel")
class LiveIntelligenceProviderTest {

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void queriesRealPublicIntelligenceProvidersSafely(@TempDir Path tmp) {
        IntelligenceProperties props = new IntelligenceProperties(
                false, 360, 20, 25L * 1024L * 1024L, 2, 1000L, 24L, false,
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
                System.getenv("DEPLOYSHIELD_NVD_API_KEY"),
                6200L,
                "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                "https://api.first.org/data/v1/epss",
                "https://api.osv.dev/v1/vulns"
        );
        IntelligenceHttpClient client = new IntelligenceHttpClient(props);
        IntelligenceCacheService cache = new IntelligenceCacheService(new StorageProperties(tmp.toString(), 50_000_000L, 2, 10));
        VulnerabilityMetadataRepository metaRepo = Mockito.mock(VulnerabilityMetadataRepository.class);
        VulnerabilityAliasRepository aliasRepo = Mockito.mock(VulnerabilityAliasRepository.class);
        KevCatalogEntryRepository kevRepo = Mockito.mock(KevCatalogEntryRepository.class);
        Mockito.when(metaRepo.findByCveIdAndProvider(Mockito.anyString(), Mockito.anyString())).thenReturn(Optional.empty());
        Mockito.when(metaRepo.save(Mockito.any())).thenAnswer(inv -> inv.getArgument(0));
        Mockito.when(aliasRepo.findByCanonicalIdAndAliasIdAndProvider(Mockito.anyString(), Mockito.anyString(), Mockito.anyString()))
                .thenReturn(Optional.empty());
        Mockito.when(kevRepo.findById(Mockito.anyString())).thenReturn(Optional.empty());
        Mockito.when(kevRepo.saveAll(Mockito.anyList())).thenAnswer(inv -> inv.getArgument(0));

        FirstEpssProvider epss = new FirstEpssProvider(props, client, cache, metaRepo, objectMapper);
        IntelligenceProvider.SyncOutcome epssOut = epss.syncCatalogOrCves(List.of("CVE-2021-44228"));
        assertThat(epssOut.success()).isTrue();
        assertThat(epssOut.recordsUpdated()).isEqualTo(1);

        OsvProvider osv = new OsvProvider(props, client, cache, metaRepo, aliasRepo, objectMapper);
        IntelligenceProvider.SyncOutcome osvOut = osv.syncCatalogOrCves(List.of("GHSA-jfh8-c2jp-5v3q"));
        assertThat(osvOut.success()).isTrue();
        assertThat(osvOut.recordsUpdated()).isEqualTo(1);

        CisaKevProvider kev = new CisaKevProvider(props, client, cache, kevRepo, metaRepo, objectMapper);
        IntelligenceProvider.SyncOutcome kevOut = kev.syncCatalogOrCves(List.of());
        assertThat(kevOut.success()).isTrue();
        assertThat(kevOut.recordsUpdated()).isGreaterThan(500);

        NistNvdProvider nvd = new NistNvdProvider(props, client, cache, metaRepo, objectMapper);
        IntelligenceProvider.SyncOutcome nvdOut = nvd.syncCatalogOrCves(List.of("CVE-2021-44228"));
        assertThat(nvdOut.success()).isTrue();
        assertThat(nvdOut.recordsUpdated()).isEqualTo(1);
    }
}
