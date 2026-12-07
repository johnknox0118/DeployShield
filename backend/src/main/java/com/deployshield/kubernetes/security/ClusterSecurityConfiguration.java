package com.deployshield.kubernetes.security;

import com.deployshield.kubernetes.repository.KubernetesClusterRepository;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class ClusterSecurityConfiguration {

    @Bean
    public ClusterAdmissionAuthFilter clusterAdmissionAuthFilter(
            ObjectProvider<KubernetesClusterRepository> clusterRepositoryProvider
    ) {
        KubernetesClusterRepository repository = clusterRepositoryProvider.getIfAvailable();
        return repository != null ? new ClusterAdmissionAuthFilter(repository) : null;
    }

    @Bean
    public FilterRegistrationBean<ClusterAdmissionAuthFilter> clusterAdmissionAuthFilterRegistration(
            ObjectProvider<ClusterAdmissionAuthFilter> filterProvider
    ) {
        ClusterAdmissionAuthFilter filter = filterProvider.getIfAvailable();
        if (filter == null) {
            return null;
        }
        FilterRegistrationBean<ClusterAdmissionAuthFilter> reg = new FilterRegistrationBean<>(filter);
        reg.setEnabled(false);
        return reg;
    }
}
