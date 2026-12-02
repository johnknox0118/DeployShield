package com.deployshield.graph;

import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface GraphEdgeRepository extends JpaRepository<GraphEdgeEntity, UUID> {
}
