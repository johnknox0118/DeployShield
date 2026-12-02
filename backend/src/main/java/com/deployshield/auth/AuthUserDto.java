package com.deployshield.auth;

import com.deployshield.user.Role;

/**
 * Matches frontend {@code AuthUser = { id, name, email, role, demo }}.
 * {@code demo} is always {@code false} for real backend users.
 */
public record AuthUserDto(
        String id,
        String name,
        String email,
        Role role,
        boolean demo
) {
}
