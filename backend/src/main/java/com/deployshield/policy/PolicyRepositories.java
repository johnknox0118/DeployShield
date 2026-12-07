package com.deployshield.policy;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

interface SecurityPolicyRepository extends JpaRepository<SecurityPolicyEntity, UUID> {
    List<SecurityPolicyEntity> findAllByOrganizationIdOrderByCreatedAtDesc(UUID organizationId);
    Optional<SecurityPolicyEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
    boolean existsByOrganizationIdAndPolicyKey(UUID organizationId, String policyKey);
}

interface SecurityPolicyVersionRepository extends JpaRepository<SecurityPolicyVersionEntity, UUID> {
    List<SecurityPolicyVersionEntity> findAllByPolicyIdAndOrganizationIdOrderByVersionNumberDesc(UUID policyId, UUID organizationId);
    Optional<SecurityPolicyVersionEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
    List<SecurityPolicyVersionEntity> findAllByOrganizationIdAndStatus(UUID organizationId, PolicyStatus status);
}

interface SecurityPolicyRuleRepository extends JpaRepository<SecurityPolicyRuleEntity, UUID> {
    List<SecurityPolicyRuleEntity> findAllByPolicyVersionIdOrderByRuleOrderAsc(UUID policyVersionId);
}

interface SecurityPolicyAssignmentRepository extends JpaRepository<SecurityPolicyAssignmentEntity, UUID> {
    List<SecurityPolicyAssignmentEntity> findAllByPolicyIdAndOrganizationId(UUID policyId, UUID organizationId);
    List<SecurityPolicyAssignmentEntity> findAllByOrganizationIdAndProjectId(UUID organizationId, UUID projectId);
}

interface DeploymentCandidateRepository extends JpaRepository<DeploymentCandidateEntity, UUID> {
    List<DeploymentCandidateEntity> findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(UUID projectId, UUID organizationId);
    Optional<DeploymentCandidateEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
}

interface PolicyEvaluationRunRepository extends JpaRepository<PolicyEvaluationRunEntity, UUID> {
    List<PolicyEvaluationRunEntity> findAllByProjectIdAndOrganizationIdOrderByEvaluatedAtDesc(UUID projectId, UUID organizationId);
    Optional<PolicyEvaluationRunEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
    List<PolicyEvaluationRunEntity> findAllByOrganizationId(UUID organizationId);
}

interface PolicyRuleResultRepository extends JpaRepository<PolicyRuleResultEntity, UUID> {
    List<PolicyRuleResultEntity> findAllByEvaluationRunIdOrderByRuleCodeAsc(UUID evaluationRunId);
}

interface PolicyViolationEvidenceRepository extends JpaRepository<PolicyViolationEvidenceEntity, UUID> {
    List<PolicyViolationEvidenceEntity> findAllByRuleResultIdIn(List<UUID> ruleResultIds);
}

interface PolicyExceptionRepository extends JpaRepository<PolicyExceptionEntity, UUID> {
    List<PolicyExceptionEntity> findAllByOrganizationIdOrderByCreatedAtDesc(UUID organizationId);
    List<PolicyExceptionEntity> findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(UUID projectId, UUID organizationId);
    Optional<PolicyExceptionEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
}

interface PolicyExceptionHistoryRepository extends JpaRepository<PolicyExceptionHistoryEntity, UUID> {
    List<PolicyExceptionHistoryEntity> findAllByExceptionIdOrderByChangedAtDesc(UUID exceptionId);
}

interface PolicyApprovalRequestRepository extends JpaRepository<PolicyApprovalRequestEntity, UUID> {
    List<PolicyApprovalRequestEntity> findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(UUID projectId, UUID organizationId);
    List<PolicyApprovalRequestEntity> findAllByOrganizationIdOrderByCreatedAtDesc(UUID organizationId);
    Optional<PolicyApprovalRequestEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
}

interface PolicyApprovalDecisionRepository extends JpaRepository<PolicyApprovalDecisionEntity, UUID> {
    List<PolicyApprovalDecisionEntity> findAllByApprovalRequestIdOrderByDecidedAtDesc(UUID approvalRequestId);
}

interface PolicySimulationRunRepository extends JpaRepository<PolicySimulationRunEntity, UUID> {
    List<PolicySimulationRunEntity> findAllByProjectIdAndOrganizationIdOrderBySimulatedAtDesc(UUID projectId, UUID organizationId);
}

interface DeploymentGateEvaluationRepository extends JpaRepository<DeploymentGateEvaluationEntity, UUID> {
    List<DeploymentGateEvaluationEntity> findAllByCandidateIdAndOrganizationIdOrderByEvaluatedAtDesc(UUID candidateId, UUID organizationId);
    List<DeploymentGateEvaluationEntity> findAllByProjectIdAndOrganizationIdOrderByEvaluatedAtDesc(UUID projectId, UUID organizationId);
}

interface DeploymentGateDecisionRepository extends JpaRepository<DeploymentGateDecisionEntity, UUID> {
    List<DeploymentGateDecisionEntity> findAllByProjectIdAndOrganizationIdOrderByDecidedAtDesc(UUID projectId, UUID organizationId);
    List<DeploymentGateDecisionEntity> findAllByCandidateIdAndOrganizationIdOrderByDecidedAtDesc(UUID candidateId, UUID organizationId);
    Optional<DeploymentGateDecisionEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
    List<DeploymentGateDecisionEntity> findAllByOrganizationId(UUID organizationId);
}

interface DeploymentDecisionHistoryRepository extends JpaRepository<DeploymentDecisionHistoryEntity, UUID> {
    List<DeploymentDecisionHistoryEntity> findAllByDecisionIdOrderByChangedAtDesc(UUID decisionId);
}
