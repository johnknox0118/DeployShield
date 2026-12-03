package com.deployshield.admin;

import com.deployshield.user.Role;
import com.deployshield.user.User;

public record AdminUserDto(
        String id,
        String name,
        String email,
        Role role,
        boolean active
) {
    public static AdminUserDto from(User user) {
        return new AdminUserDto(
                user.getId().toString(),
                user.getName(),
                user.getEmail(),
                user.getRole(),
                user.isActive()
        );
    }
}
