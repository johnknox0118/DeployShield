package com.deployshield.intelligence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.deployshield.config.IntelligenceProperties;
import com.deployshield.config.StorageProperties;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.math.BigDecimal;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mockito;

class IntelligenceProviderAndHttpClientTest {

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void nvdParserHandlesCvssMetricsAndRejectedStatus(@TempDir Path tmp) throws Exception {
        IntelligenceProperties props = defaultProps(false);
        IntelligenceCacheService cache = new IntelligenceCacheService(new StorageProperties(tmp.toString(), 10_000_000L, 2, 10));
        VulnerabilityMetadataRepository metaRepo = Mockito.mock(VulnerabilityMetadataRepository.class);
        Mockito.when(metaRepo.findByCveIdAndProvider(Mockito.anyString(), Mockito.anyString())).thenReturn(Optional.empty());
        Mockito.when(metaRepo.save(Mockito.any())).thenAnswer(inv -> inv.getArgument(0));

        NistNvdProvider nvd = new NistNvdProvider(props, new IntelligenceHttpClient(props), cache, metaRepo, objectMapper);
        String json = """
                {
                  "vulnerabilities": [
                    {
                      "cve": {
                        "id": "CVE-2021-44228",
                        "vulnStatus": "Analyzed",
                        "published": "2021-12-10T10:15:09.143",
                        "lastModified": "2024-11-21T16:15:00.000",
                        "descriptions": [{"lang": "en", "value": "Apache Log4j2 JNDI lookup RCE"}],
                        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-502"}]}],
                        "references": [{"url": "https://logging.apache.org/log4j/2.x/security.html"}],
                        "metrics": {
                          "cvssMetricV31": [{
                            "source": "nvd@nist.gov",
                            "type": "Primary",
                            "cvssData": {"version": "3.1", "baseScore": 10.0, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}
                          }]
                        }
                      }
                    },
                    {
                      "cve": {
                        "id": "CVE-2023-99999",
                        "vulnStatus": "Rejected",
                        "descriptions": [{"lang": "en", "value": "Rejected duplicate"}]
                      }
                    }
                  ]
                }
                """;
        int count = nvd.ingestSingleCveResponse(json.getBytes(StandardCharsets.UTF_8));
        assertThat(count).isEqualTo(2);
        Mockito.verify(metaRepo, Mockito.times(2)).save(Mockito.argThat(m ->
                ("CVE-2021-44228".equals(m.getCveId()) && m.getCvssBaseScore().compareTo(new BigDecimal("10.0")) == 0
                        && "ANALYZED".equals(m.getVulnStatus()) && m.getCweIdsJson().contains("CWE-502"))
                || ("CVE-2023-99999".equals(m.getCveId()) && "REJECTED".equals(m.getVulnStatus()))
        ));
    }

    @Test
    void epssParserValidatesUnitBoundsAndMissingData() throws Exception {
        IntelligenceProperties props = defaultProps(false);
        IntelligenceCacheService cache = new IntelligenceCacheService(new StorageProperties(System.getProperty("java.io.tmpdir"), 10_000_000L, 2, 10));
        VulnerabilityMetadataRepository metaRepo = Mockito.mock(VulnerabilityMetadataRepository.class);
        Mockito.when(metaRepo.findByCveIdAndProvider(Mockito.anyString(), Mockito.anyString())).thenReturn(Optional.empty());
        Mockito.when(metaRepo.save(Mockito.any())).thenAnswer(inv -> inv.getArgument(0));

        FirstEpssProvider epss = new FirstEpssProvider(props, new IntelligenceHttpClient(props), cache, metaRepo, objectMapper);
        String json = """
                {
                  "version": "1.0",
                  "data": [
                    {"cve": "CVE-2021-44228", "epss": "0.975650000", "percentile": "0.999920000", "date": "2026-12-01"},
                    {"cve": "CVE-2022-00001", "epss": "1.45", "percentile": "0.50", "date": "2026-12-01"}
                  ]
                }
                """;
        FirstEpssProvider.EpssIngestResult res = epss.ingestRawResponse(json.getBytes(StandardCharsets.UTF_8));
        assertThat(res.updated()).isEqualTo(1);
        assertThat(FirstEpssProvider.parseBoundedUnitDecimal("-0.1")).isNull();
        assertThat(FirstEpssProvider.parseBoundedUnitDecimal("1.01")).isNull();
        assertThat(FirstEpssProvider.parseBoundedUnitDecimal("0.42")).isEqualByComparingTo("0.42");
    }

    @Test
    void osvParserExtractsWithdrawnAliasesAndFixedVersions(@TempDir Path tmp) throws Exception {
        IntelligenceProperties props = defaultProps(false);
        IntelligenceCacheService cache = new IntelligenceCacheService(new StorageProperties(tmp.toString(), 10_000_000L, 2, 10));
        VulnerabilityMetadataRepository metaRepo = Mockito.mock(VulnerabilityMetadataRepository.class);
        VulnerabilityAliasRepository aliasRepo = Mockito.mock(VulnerabilityAliasRepository.class);
        Mockito.when(metaRepo.findByCveIdAndProvider(Mockito.anyString(), Mockito.anyString())).thenReturn(Optional.empty());
        Mockito.when(metaRepo.save(Mockito.any())).thenAnswer(inv -> inv.getArgument(0));
        Mockito.when(aliasRepo.findByCanonicalIdAndAliasIdAndProvider(Mockito.anyString(), Mockito.anyString(), Mockito.anyString()))
                .thenReturn(Optional.empty());

        OsvProvider osv = new OsvProvider(props, new IntelligenceHttpClient(props), cache, metaRepo, aliasRepo, objectMapper);
        String json = """
                {
                  "id": "GHSA-jfh8-c2jp-5v3q",
                  "summary": "Log4j RCE",
                  "withdrawn": "2024-01-01T00:00:00Z",
                  "aliases": ["CVE-2021-44228"],
                  "affected": [{"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0"}, {"fixed": "2.15.0"}, {"fixed": "2.17.1"}]}]}],
                  "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
                  "references": [{"type": "ADVISORY", "url": "https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q"}]
                }
                """;
        int updated = osv.ingestRawOsvVuln("GHSA-jfh8-c2jp-5v3q", json.getBytes(StandardCharsets.UTF_8));
        assertThat(updated).isEqualTo(1);
        Mockito.verify(aliasRepo).save(Mockito.argThat(a -> "CVE-2021-44228".equals(a.getCanonicalId()) && "GHSA-jfh8-c2jp-5v3q".equals(a.getAliasId())));
        Mockito.verify(metaRepo).save(Mockito.argThat(m -> "WITHDRAWN".equals(m.getVulnStatus()) && m.getFixedVersionsJson().contains("2.17.1")));
    }

    @Test
    void kevOfflineCacheFallbackRecoversWhenNetworkFails(@TempDir Path tmp) throws Exception {
        IntelligenceProperties props = defaultProps(false);
        IntelligenceCacheService cache = new IntelligenceCacheService(new StorageProperties(tmp.toString(), 10_000_000L, 2, 10));
        IntelligenceHttpClient failingHttp = Mockito.mock(IntelligenceHttpClient.class);
        Mockito.when(failingHttp.get(Mockito.any(), Mockito.any())).thenThrow(new IOException("Offline"));

        KevCatalogEntryRepository kevRepo = Mockito.mock(KevCatalogEntryRepository.class);
        Mockito.when(kevRepo.count()).thenReturn(0L);
        Mockito.when(kevRepo.findById(Mockito.anyString())).thenReturn(Optional.empty());
        Mockito.when(kevRepo.saveAll(Mockito.anyList())).thenAnswer(inv -> inv.getArgument(0));
        VulnerabilityMetadataRepository metaRepo = Mockito.mock(VulnerabilityMetadataRepository.class);
        Mockito.when(metaRepo.findByCveIdAndProvider(Mockito.anyString(), Mockito.anyString())).thenReturn(Optional.empty());
        Mockito.when(metaRepo.save(Mockito.any())).thenAnswer(inv -> inv.getArgument(0));

        String cachedKev = """
                {
                  "catalogVersion": "2026.12.01",
                  "vulnerabilities": [
                    {
                      "cveID": "CVE-2021-44228",
                      "vendorProject": "Apache",
                      "product": "Log4j",
                      "vulnerabilityName": "Log4j2 JNDI Injection",
                      "dateAdded": "2021-12-10",
                      "requiredAction": "Apply updates",
                      "dueDate": "2021-12-24",
                      "knownRansomwareCampaignUse": "Known"
                    }
                  ]
                }
                """;
        cache.writeAtomic("cisa-kev.json", cachedKev.getBytes(StandardCharsets.UTF_8));

        CisaKevProvider kev = new CisaKevProvider(props, failingHttp, cache, kevRepo, metaRepo, objectMapper);
        IntelligenceProvider.SyncOutcome outcome = kev.syncCatalogOrCves(List.of());
        assertThat(outcome.success()).isFalse();
        Mockito.verify(kevRepo).saveAll(Mockito.argThat(list -> {
            int n = 0;
            for (KevCatalogEntryEntity ignored : list) n++;
            return n == 1;
        }));
    }

    @Test
    void httpClientEnforcesSsrfAndHandles429RetryAndSizeCap() throws Exception {
        IntelligenceHttpClient strictClient = new IntelligenceHttpClient(defaultProps(false));
        assertThatThrownBy(() -> strictClient.get(URI.create("http://127.0.0.1:8080/test"), Map.of()))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("HTTPS");
        assertThatThrownBy(() -> strictClient.get(URI.create("https://169.254.169.254/latest/meta-data"), Map.of()))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("private or internal address");

        AtomicInteger calls = new AtomicInteger(0);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/retry", ex -> {
            int c = calls.incrementAndGet();
            if (c == 1) {
                ex.getResponseHeaders().add("Retry-After", "0");
                ex.sendResponseHeaders(429, -1);
            } else {
                byte[] body = "{\"ok\":true}".getBytes(StandardCharsets.UTF_8);
                ex.sendResponseHeaders(200, body.length);
                ex.getResponseBody().write(body);
            }
            ex.close();
        });
        server.createContext("/toolarge", ex -> {
            byte[] body = new byte[2048];
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        server.start();
        try {
            IntelligenceProperties testProps = new IntelligenceProperties(
                    false, 60, 5, 512, 2, 10, 24, true,
                    "https://services.nvd.nist.gov/rest/json/cves/2.0", "", 0,
                    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                    "https://api.first.org/data/v1/epss",
                    "https://api.osv.dev/v1/vulns"
            );
            IntelligenceHttpClient loopbackClient = new IntelligenceHttpClient(testProps);
            int port = server.getAddress().getPort();
            byte[] resp = loopbackClient.get(URI.create("http://127.0.0.1:" + port + "/retry"), Map.of());
            assertThat(new String(resp, StandardCharsets.UTF_8)).isEqualTo("{\"ok\":true}");
            assertThat(calls.get()).isEqualTo(2);

            assertThatThrownBy(() -> loopbackClient.get(URI.create("http://127.0.0.1:" + port + "/toolarge"), Map.of()))
                    .isInstanceOf(IOException.class)
                    .hasMessageContaining("exceeded size limit");
        } finally {
            server.stop(0);
        }
    }

    private static IntelligenceProperties defaultProps(boolean allowInsecure) {
        return new IntelligenceProperties(
                false, 360, 10, 1_048_576, 1, 10, 24, allowInsecure,
                "https://services.nvd.nist.gov/rest/json/cves/2.0", "", 0,
                "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                "https://api.first.org/data/v1/epss",
                "https://api.osv.dev/v1/vulns"
        );
    }
}
