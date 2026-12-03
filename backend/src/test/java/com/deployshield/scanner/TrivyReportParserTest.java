package com.deployshield.scanner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.deployshield.finding.FindingType;
import com.deployshield.finding.NormalizedFindingCandidate;
import com.deployshield.finding.Severity;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class TrivyReportParserTest {

    private final TrivyReportParser parser = new TrivyReportParser(new ObjectMapper());

    @TempDir
    Path tempDir;

    @Test
    void parsesValidReportAndRedactsRawSecretMatches() throws Exception {
        String json = """
                {
                  "SchemaVersion": 2,
                  "Results": [
                    {
                      "Target": "/scan/input/requirements.txt",
                      "Vulnerabilities": [
                        {
                          "VulnerabilityID": "CVE-2025-0001",
                          "PkgName": "requests",
                          "InstalledVersion": "2.31.0",
                          "FixedVersion": "2.32.4",
                          "Severity": "HIGH",
                          "Title": "Redirect leak",
                          "Description": "Desc",
                          "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2025-0001"
                        }
                      ]
                    },
                    {
                      "Target": "/scan/input/secrets.env",
                      "Secrets": [
                        {
                          "RuleID": "aws-access-key-id",
                          "Category": "AWS",
                          "Severity": "CRITICAL",
                          "Title": "AWS Access Key ID",
                          "StartLine": 2,
                          "EndLine": 2,
                          "Match": "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"
                        }
                      ]
                    }
                  ]
                }
                """;
        Path report = tempDir.resolve("report.json");
        Files.writeString(report, json, StandardCharsets.UTF_8);

        List<NormalizedFindingCandidate> parsed = parser.parseReportFile(report, 1024 * 1024, "0.77.0");
        assertThat(parsed).hasSize(2);
        assertThat(parsed.get(0).type()).isEqualTo(FindingType.VULNERABILITY);
        assertThat(parsed.get(0).filePath()).isEqualTo("requirements.txt");
        assertThat(parsed.get(1).type()).isEqualTo(FindingType.SECRET);
        assertThat(parsed.get(1).severity()).isEqualTo(Severity.CRITICAL);
        assertThat(parsed.get(1).evidence()).contains("redacted").doesNotContain("AKIAIOSFODNN7EXAMPLE");
    }

    @Test
    void rejectsMalformedEmptyAndOversizedOutputs() throws Exception {
        Path empty = tempDir.resolve("empty.json");
        Files.write(empty, new byte[0]);
        assertThatThrownBy(() -> parser.parseReportFile(empty, 1024, "0.77.0"))
                .isInstanceOf(ScannerExecutionException.class)
                .extracting("errorCode").isEqualTo("SCANNER_EMPTY_OUTPUT");

        Path malformed = tempDir.resolve("bad.json");
        Files.writeString(malformed, "{not-valid-json");
        assertThatThrownBy(() -> parser.parseReportFile(malformed, 1024, "0.77.0"))
                .isInstanceOf(ScannerExecutionException.class)
                .extracting("errorCode").isEqualTo("SCANNER_MALFORMED_OUTPUT");

        Path large = tempDir.resolve("large.json");
        Files.writeString(large, "{\"SchemaVersion\":2,\"Results\":[]}");
        assertThatThrownBy(() -> parser.parseReportFile(large, 5, "0.77.0"))
                .isInstanceOf(ScannerExecutionException.class)
                .extracting("errorCode").isEqualTo("SCANNER_OUTPUT_TOO_LARGE");
    }
}
