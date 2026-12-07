package com.deployshield.integration.security;

import com.deployshield.integration.provider.CiProviderType;
import java.security.Principal;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;

public record MachinePrincipal(
        UUID credentialId,
        String publicCredentialId,
        UUID organizationId,
        UUID integrationId,
        UUID projectId,
        CiProviderType providerType,
        String canonicalRepoIdentity,
        String repositoryUrl,
        List<String> allowedGitRefs,
        List<String> allowedEnvironments,
        Set<MachineScope> scopes,
        Instant expiresAt
) implements Principal {

    @Override
    public String getName() {
        return "machine:" + publicCredentialId;
    }

    public boolean hasScope(MachineScope scope) {
        return scopes != null && scopes.contains(scope);
    }
}
