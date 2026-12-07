package com.deployshield.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.deployshield.common.BadRequestException;
import com.deployshield.integration.provider.IntegrationStatus;
import com.deployshield.integration.provider.SourceVerificationStatus;
import com.deployshield.integration.security.IntegrationProperties;
import com.deployshield.integration.security.MachineScope;
import com.deployshield.integration.security.MachineTokenHasher;
import com.deployshield.integration.security.WebhookSecretCryptoService;
import com.deployshield.integration.security.WebhookSignatureVerifier;
import com.deployshield.policy.GateDecisionType;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class CiIntegrationUnitAndSecurityTest {

    @Test
    void machineTokenHasherProducesHighEntropyOpaqueTokensWithConstantTimeVerify() {
        MachineTokenHasher hasher = new MachineTokenHasher();
        var t1 = hasher.generateToken();
        var t2 = hasher.generateToken();

        assertThat(t1.publicCredentialId()).startsWith("dsc_");
        assertThat(t1.plaintextToken()).startsWith("dsp_m_dsc_");
        assertThat(t1.plaintextToken()).isNotEqualTo(t2.plaintextToken());
        assertThat(t1.tokenHashHex()).hasSize(64);
        assertThat(hasher.hasValidPrefix(t1.plaintextToken())).isTrue();
        assertThat(hasher.hasValidPrefix("short")).isFalse();

        String recomputed = hasher.sha256Hex(t1.plaintextToken());
        assertThat(hasher.constantTimeHashEquals(recomputed, t1.tokenHashHex())).isTrue();
        assertThat(hasher.constantTimeHashEquals(recomputed, t2.tokenHashHex())).isFalse();
    }

    @Test
    void webhookSecretCryptoEncryptsAndDetectsTampering() {
        IntegrationProperties props = new IntegrationProperties(
                "dGhpcy1pcy1hLTMyLWJ5dGUtdGVzdC1rZXktMTIzNDU2",
                false, 365, 90, 262144, 2, 20, 300, 120
        );
        WebhookSecretCryptoService crypto = new WebhookSecretCryptoService(props);

        String secret = "whsec_high_entropy_github_secret_987654321";
        String ciphertext = crypto.encrypt(secret);
        assertThat(ciphertext).doesNotContain(secret);
        assertThat(crypto.decrypt(ciphertext)).isEqualTo(secret);

        String tampered = ciphertext.substring(0, ciphertext.length() - 2) + "AA";
        assertThatThrownBy(() -> crypto.decrypt(tampered)).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void webhookSignatureVerifierValidatesRawHmacSha256AndRejectsTampering() {
        WebhookSignatureVerifier verifier = new WebhookSignatureVerifier();
        String secret = "super-secret-webhook-signing-key-2026";
        byte[] payload = "{\"ref\":\"refs/heads/main\",\"after\":\"a1b2c3d4e5f60718293a4b5c6d7e8f9012345678\"}"
                .getBytes(StandardCharsets.UTF_8);

        String validSig = verifier.computeGitHubSha256Header(secret, payload);
        assertThat(verifier.verifyGitHubSha256(secret, payload, validSig)).isTrue();
        assertThat(verifier.verifyGitHubSha256(secret, payload, "sha1=deadbeef")).isFalse();
        assertThat(verifier.verifyGitHubSha256("wrong-secret", payload, validSig)).isFalse();

        byte[] modified = "{\"ref\":\"refs/heads/dev\",\"after\":\"a1b2c3d4e5f60718293a4b5c6d7e8f9012345678\"}"
                .getBytes(StandardCharsets.UTF_8);
        assertThat(verifier.verifyGitHubSha256(secret, modified, validSig)).isFalse();
    }

    @Test
    void continuationTruthTableStrictlyFailsClosedUnlessAuthoritativeValidPassOnVerifiedCommit() {
        assertThat(PipelineGateEnforcementService.computeContinuationAllowed(
                IntegrationStatus.ACTIVE, SourceVerificationStatus.VERIFIED_COMMIT,
                GateDecisionType.PASS, true, "VALID", 0, 0
        )).isTrue();

        assertThat(PipelineGateEnforcementService.computeContinuationAllowed(
                IntegrationStatus.ACTIVE, SourceVerificationStatus.VERIFIED_COMMIT,
                GateDecisionType.BLOCK, false, "VALID", 1, 0
        )).isFalse();

        assertThat(PipelineGateEnforcementService.computeContinuationAllowed(
                IntegrationStatus.ACTIVE, SourceVerificationStatus.VERIFIED_COMMIT,
                GateDecisionType.REVIEW_REQUIRED, false, "VALID", 0, 1
        )).isFalse();

        assertThat(PipelineGateEnforcementService.computeContinuationAllowed(
                IntegrationStatus.ACTIVE, SourceVerificationStatus.UNVERIFIED_ARCHIVE,
                GateDecisionType.PASS, true, "VALID", 0, 0
        )).isFalse();

        assertThat(PipelineGateEnforcementService.computeContinuationAllowed(
                IntegrationStatus.DISABLED, SourceVerificationStatus.VERIFIED_COMMIT,
                GateDecisionType.PASS, true, "VALID", 0, 0
        )).isFalse();

        assertThat(PipelineGateEnforcementService.computeContinuationAllowed(
                IntegrationStatus.ACTIVE, SourceVerificationStatus.VERIFIED_COMMIT,
                GateDecisionType.PASS, true, "STALE", 0, 0
        )).isFalse();

        assertThat(PipelineGateEnforcementService.computeContinuationAllowed(
                IntegrationStatus.ACTIVE, SourceVerificationStatus.VERIFIED_COMMIT,
                GateDecisionType.PASS, true, "EXPIRED", 0, 0
        )).isFalse();
    }

    @Test
    void canonicalRepoIdentityAndEnvironmentNormalizationRejectInvalidInputs() {
        assertThat(CiIntegrationService.normalizeCanonicalIdentity(null, "https://github.com/Acme-Org/Pay-Service.git"))
                .isEqualTo("acme-org/pay-service");
        assertThat(CiIntegrationService.normalizeEnvironment("prod")).isEqualTo("PRODUCTION");
        assertThat(CiIntegrationService.normalizeEnvironment("Testing")).isEqualTo("TESTING");
        assertThatThrownBy(() -> CiIntegrationService.normalizeEnvironment("UNKNOWN"))
                .isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> CiIntegrationService.normalizeCanonicalIdentity("../../etc/passwd", "https://github.com/a/b"))
                .isInstanceOf(BadRequestException.class);
        assertThat(MachineScope.fromString("pipeline:trigger")).isEqualTo(MachineScope.PIPELINE_TRIGGER);
    }
}
