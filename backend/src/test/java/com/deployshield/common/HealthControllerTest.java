package com.deployshield.common;

import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.deployshield.audit.AuditService;
import com.deployshield.config.AppProperties;
import com.deployshield.config.CookieProperties;
import com.deployshield.config.CorsProperties;
import com.deployshield.config.RestAccessDeniedHandler;
import com.deployshield.config.RestAuthenticationEntryPoint;
import com.deployshield.config.SecurityConfig;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(controllers = HealthController.class)
@Import({SecurityConfig.class, RestAuthenticationEntryPoint.class, RestAccessDeniedHandler.class})
@EnableConfigurationProperties({AppProperties.class, CorsProperties.class, CookieProperties.class})
@TestPropertySource(properties = {
        "deployshield.app.version=0.1.0-test",
        "deployshield.app.default-organization-name=Default Org",
        "deployshield.app.default-organization-slug=default",
        "deployshield.cors.allowed-origins=http://localhost:5173",
        "deployshield.security.cookie.secure=false",
        "deployshield.security.cookie.same-site=Lax"
})
class HealthControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private JdbcTemplate jdbcTemplate;

    @MockitoBean
    private AuditService auditService;

    @Test
    void returnsUpAndSetsXsrfCookieWhenDatabaseResponds() throws Exception {
        when(jdbcTemplate.queryForObject("SELECT 1", Integer.class)).thenReturn(1);

        mockMvc.perform(get("/api/v1/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"))
                .andExpect(jsonPath("$.version").value("0.1.0-test"))
                .andExpect(jsonPath("$.checkedAt").isNotEmpty())
                .andExpect(cookie().exists("XSRF-TOKEN"));
    }

    @Test
    void returnsDown503WithoutLeakingExceptionDetailsWhenDatabaseFails() throws Exception {
        when(jdbcTemplate.queryForObject("SELECT 1", Integer.class))
                .thenThrow(new DataAccessResourceFailureException("FATAL: password authentication failed"));

        mockMvc.perform(get("/api/v1/health"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.status").value("DOWN"))
                .andExpect(jsonPath("$.version").value("0.1.0-test"))
                .andExpect(jsonPath("$.message").doesNotExist());
    }
}
