package com.deployshield.finding;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class SecretRedactorTest {

    @Test
    void redactsCredentialsTokensUrlsAndPrivateKeys() {
        String rawAws = "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        String awsOut = SecretRedactor.redactText(rawAws);
        assertThat(awsOut).contains("[REDACTED]").doesNotContain("wJalrXUtnFEMI");

        String rawUrl = "https://alice:SuperSecretPass99@github.com/org/repo.git";
        String urlOut = SecretRedactor.redactText(rawUrl);
        assertThat(urlOut).contains("https://[REDACTED]:[REDACTED]@github.com").doesNotContain("SuperSecretPass99");

        String rawBearer = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig";
        String bearerOut = SecretRedactor.redactText(rawBearer);
        assertThat(bearerOut).contains("[REDACTED]").doesNotContain("eyJhbGciOiJIUzI1NiJ9");

        String rawKey = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA123456\n-----END RSA PRIVATE KEY-----";
        String keyOut = SecretRedactor.redactText(rawKey);
        assertThat(keyOut).contains("-----BEGIN PRIVATE KEY-----[REDACTED]-----END PRIVATE KEY-----")
                .doesNotContain("MIIEowIBAAKCAQEA123456");

        String rawPrefix = "token=AKIAIOSFODNN7EXAMPLE";
        String prefixOut = SecretRedactor.redactText(rawPrefix);
        assertThat(prefixOut).doesNotContain("AKIAIOSFODNN7EXAMPLE");
    }
}
