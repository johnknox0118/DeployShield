package com.deployshield.policy;

import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingType;
import com.deployshield.finding.SecretRedactor;
import com.deployshield.finding.Severity;
import java.util.List;
import org.springframework.stereotype.Component;

/**
 * Evaluates secret detection policies strictly using redacted summaries.
 * Never outputs raw secret literals and flags credential revocation as manual external confirmation.
 */
@Component
public class SecretPolicyEvaluator {

    public RuleEvaluationResult evaluate(
            SecurityPolicyRuleEntity rule,
            PolicyEvidenceCollector.CollectedEvidence ev
    ) {
        if (ev.scan() == null || ev.freshnessState() == EvidenceFreshnessState.FAILED
                || ev.freshnessState() == EvidenceFreshnessState.UNAVAILABLE) {
            return RuleEvaluationResult.unknown("COMPLETED_SCAN", "Completed scan required for secret detection evaluation.");
        }
        String csv = ev.scan().getScannersCsv() != null ? ev.scan().getScannersCsv() : "";
        if (!csv.contains("Secrets")) {
            return RuleEvaluationResult.unknown("SECRET_SCAN", "Secrets scanner was not enabled on this scan.");
        }

        List<Finding> secrets = ev.activeFindings().stream()
                .filter(f -> f.getType() == FindingType.SECRET)
                .toList();

        boolean expectedAllow = PolicyEvalMath.parseBool(rule.getThresholdJson());

        if ("BLOCK_CONFIRMED_SECRETS".equals(rule.getRuleType())) {
            List<Finding> confirmed = secrets.stream()
                    .filter(f -> f.getSeverity() == Severity.CRITICAL || f.getSeverity() == Severity.HIGH)
                    .toList();
            boolean ok = PolicyEvalMath.evalBool(!confirmed.isEmpty(), rule.getOperator(), expectedAllow);
            if (ok) {
                return RuleEvaluationResult.satisfied("0 confirmed", String.valueOf(expectedAllow),
                        "No confirmed hardcoded secrets found within scan scope (note: revocation requires external provider audit).");
            }
            return RuleEvaluationResult.violated(confirmed.size() + " secret(s)", String.valueOf(expectedAllow),
                    "Confirmed hardcoded credential literal(s) detected; raw secret values strictly redacted. "
                            + "Removing from source does not revoke an active credential until rotated externally.",
                    confirmed.stream().limit(25).map(f -> new RuleEvaluationResult.ViolationItem(
                            "REDACTED_SECRET_FINDING", f.getId(), f.getFilePath(), f.getLineStart(), "CONFIRMED",
                            SecretRedactor.formatRedactedSecretEvidence(
                                    f.getRuleId(), SecretRedactor.redactText(f.getTitle()), f.getFilePath(), f.getLineStart())
                    )).toList());
        }

        if ("REVIEW_UNCERTAIN_SECRETS".equals(rule.getRuleType())) {
            List<Finding> suspected = secrets.stream()
                    .filter(f -> f.getSeverity() != Severity.CRITICAL && f.getSeverity() != Severity.HIGH)
                    .toList();
            boolean ok = PolicyEvalMath.evalBool(!suspected.isEmpty(), rule.getOperator(), expectedAllow);
            if (ok) {
                return RuleEvaluationResult.satisfied("0 suspected", String.valueOf(expectedAllow),
                        "No uncertain/low-confidence secret declarations remaining.");
            }
            return RuleEvaluationResult.violated(suspected.size() + " suspected", String.valueOf(expectedAllow),
                    "Detected " + suspected.size() + " suspected credential(s) requiring analyst verification (values redacted).",
                    suspected.stream().limit(25).map(f -> new RuleEvaluationResult.ViolationItem(
                            "REDACTED_SUSPECT_SECRET", f.getId(), f.getFilePath(), f.getLineStart(), "UNCERTAIN",
                            SecretRedactor.formatRedactedSecretEvidence(
                                    f.getRuleId(), SecretRedactor.redactText(f.getTitle()), f.getFilePath(), f.getLineStart())
                    )).toList());
        }

        return RuleEvaluationResult.notApplicable("Unhandled secret rule: " + rule.getRuleType());
    }
}
