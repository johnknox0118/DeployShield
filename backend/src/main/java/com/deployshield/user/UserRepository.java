package com.deployshield.user;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface UserRepository extends JpaRepository<User, UUID> {

    @Query("SELECT u FROM User u JOIN FETCH u.organization WHERE LOWER(u.email) = LOWER(:email)")
    Optional<User> findByEmailWithOrganization(@Param("email") String email);

    boolean existsByEmailIgnoreCase(String email);
}
