package com.deployshield.config;

import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class OpenApiConfig {

    @Bean
    public OpenAPI deployShieldOpenApi(AppProperties appProperties) {
        return new OpenAPI()
                .info(new Info()
                        .title("DeployShield Backend API")
                        .version(appProperties.version())
                        .description("Context-Aware Container Security and Automated Deployment Risk Prevention Platform (Phase 1 Foundation)"));
    }
}
