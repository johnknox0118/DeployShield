package com.deployshield.policy;

import java.time.Clock;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class PolicyClockConfig {

    @Bean
    public Clock policyClock() {
        return Clock.systemUTC();
    }
}
