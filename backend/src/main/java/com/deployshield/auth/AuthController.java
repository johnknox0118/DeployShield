package com.deployshield.auth;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/auth")
@Tag(name = "Authentication", description = "HttpOnly cookie session authentication")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/login")
    @Operation(summary = "Authenticate with email and password and establish an HttpOnly session cookie")
    public ResponseEntity<AuthUserDto> login(
            @Valid @RequestBody LoginRequest requestBody,
            HttpServletRequest request,
            HttpServletResponse response
    ) {
        return ResponseEntity.ok(authService.login(requestBody, request, response));
    }

    @PostMapping("/register")
    @Operation(summary = "Register a new Developer account and establish an HttpOnly session cookie")
    public ResponseEntity<AuthUserDto> register(
            @Valid @RequestBody RegisterRequest requestBody,
            HttpServletRequest request,
            HttpServletResponse response
    ) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(authService.register(requestBody, request, response));
    }

    @GetMapping("/me")
    @Operation(summary = "Return the currently authenticated user, or 401 when signed out")
    public ResponseEntity<AuthUserDto> me(@AuthenticationPrincipal DeployShieldPrincipal principal) {
        return ResponseEntity.ok(principal.toDto());
    }

    @PostMapping("/logout")
    @Operation(summary = "Invalidate the current server session and clear the session cookie")
    public ResponseEntity<Void> logout(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            HttpServletRequest request,
            HttpServletResponse response
    ) {
        authService.logout(principal, request, response);
        return ResponseEntity.noContent().build();
    }
}
