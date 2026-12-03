package com.deployshield.project;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.deployshield.common.BadRequestException;
import com.deployshield.config.GitIngestionProperties;
import java.net.InetAddress;
import java.util.List;
import org.junit.jupiter.api.Test;

class GitUrlAndSsrfValidatorTest {

    private final GitUrlAndSsrfValidator validator = new GitUrlAndSsrfValidator(
            new GitIngestionProperties(true, List.of("github.com", "gitlab.com"), 10_000_000L, 100, 10, 1_000_000L, 30, 2)
    );

    @Test
    void acceptsApprovedPublicHttpsRepositoryUrls() {
        assertThat(validator.validateAndNormalizeUrl("https://github.com/octocat/Hello-World/"))
                .isEqualTo("https://github.com/octocat/Hello-World");
        assertThat(validator.validateAndNormalizeUrl("https://GITLAB.COM/group/repo.git"))
                .isEqualTo("https://gitlab.com/group/repo.git");
    }

    @Test
    void rejectsUnsafeProtocolsHostsCredentialsPortsAndLocalTargets() {
        assertCode("http://github.com/org/repo", "UNSUPPORTED_REPOSITORY_SCHEME");
        assertCode("ssh://git@github.com/org/repo.git", "UNSUPPORTED_REPOSITORY_SCHEME");
        assertCode("file:///etc/passwd", "UNSUPPORTED_REPOSITORY_SCHEME");
        assertCode("https://user:secret@github.com/org/repo", "CREDENTIALS_IN_URL_FORBIDDEN");
        assertCode("https://github.com:8443/org/repo", "UNSUPPORTED_PORT");
        assertCode("https://localhost/org/repo", "SSRF_HOST_BLOCKED");
        assertCode("https://127.0.0.1/org/repo", "IP_LITERAL_FORBIDDEN");
        assertCode("https://[::1]/org/repo", "IP_LITERAL_FORBIDDEN");
        assertCode("https://169.254.169.254/latest/meta-data", "IP_LITERAL_FORBIDDEN");
        assertCode("https://github.com.evil.com/org/repo", "UNAPPROVED_GIT_HOST");
        assertCode("https://bitbucket.org/org/repo", "UNAPPROVED_GIT_HOST");
        assertCode("https://github.com/org/repo?token=abc", "INVALID_REPOSITORY_URL");
    }

    @Test
    void blocksLoopbackPrivateMetadataLinkLocalAndIpv6NonPublicAddresses() throws Exception {
        assertThat(GitUrlAndSsrfValidator.isDisallowedAddress(InetAddress.getByName("127.0.0.1"))).isTrue();
        assertThat(GitUrlAndSsrfValidator.isDisallowedAddress(InetAddress.getByName("10.0.0.5"))).isTrue();
        assertThat(GitUrlAndSsrfValidator.isDisallowedAddress(InetAddress.getByName("172.16.4.2"))).isTrue();
        assertThat(GitUrlAndSsrfValidator.isDisallowedAddress(InetAddress.getByName("192.168.1.10"))).isTrue();
        assertThat(GitUrlAndSsrfValidator.isDisallowedAddress(InetAddress.getByName("169.254.169.254"))).isTrue();
        assertThat(GitUrlAndSsrfValidator.isDisallowedAddress(InetAddress.getByName("100.64.0.1"))).isTrue();
        assertThat(GitUrlAndSsrfValidator.isDisallowedAddress(InetAddress.getByName("0.0.0.0"))).isTrue();
        assertThat(GitUrlAndSsrfValidator.isDisallowedAddress(InetAddress.getByName("::1"))).isTrue();
        assertThat(GitUrlAndSsrfValidator.isDisallowedAddress(InetAddress.getByName("fe80::1"))).isTrue();
        assertThat(GitUrlAndSsrfValidator.isDisallowedAddress(InetAddress.getByName("fd00::1"))).isTrue();
        assertThat(GitUrlAndSsrfValidator.isDisallowedAddress(InetAddress.getByName("::ffff:127.0.0.1"))).isTrue();
        assertThat(GitUrlAndSsrfValidator.isDisallowedAddress(InetAddress.getByName("::ffff:169.254.169.254"))).isTrue();
        assertThat(GitUrlAndSsrfValidator.isDisallowedAddress(InetAddress.getByName("140.82.121.4"))).isFalse();
    }

    @Test
    void validatesRedirectDestinationsStrictly() {
        assertThatThrownBy(() -> validator.validateRedirectTarget("http://github.com/org/repo"))
                .isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> validator.validateRedirectTarget("https://169.254.169.254/latest/meta-data"))
                .isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> validator.validateRedirectTarget("https://evil.example/org/repo"))
                .isInstanceOf(BadRequestException.class);
    }

    private void assertCode(String url, String expectedCode) {
        assertThatThrownBy(() -> validator.validateAndNormalizeUrl(url))
                .isInstanceOf(BadRequestException.class)
                .extracting("code")
                .isEqualTo(expectedCode);
    }
}
