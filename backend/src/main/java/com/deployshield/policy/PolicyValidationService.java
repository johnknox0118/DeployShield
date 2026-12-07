package com.deployshield.policy;

import com.deployshield.common.BadRequestException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Collection;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.stereotype.Service;

/**
 * Enforces strict schema validation, operator allowlists, resource/payload limits,
 * and rejects any arbitrary expression/script injection in Phase 8 policy definitions.
 */
@Service
public class PolicyValidationService {

    public static final int MAX_RULES_PER_VERSION = 50;
    public static final int MAX_PAYLOAD_BYTES = 65_536;
    public static final int MAX_LIST_ITEMS = 25;
    private static final Pattern SAFE_CODE = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._-]{1,78}$");
    private static final Pattern SAFE_KEY = Pattern.compile("^[a-z0-9][a-z0-9._-]{2,78}$");

    private final PolicyRuleRegistry registry;
    private final ObjectMapper objectMapper;

    public PolicyValidationService(PolicyRuleRegistry registry, ObjectMapper objectMapper) {
        this.registry = registry;
        this.objectMapper = objectMapper;
    }

    public void validatePolicyHeader(String policyKey, String name, PolicyScope scope) {
        if (policyKey == null || !SAFE_KEY.matcher(policyKey.trim()).matches()) {
            throw new BadRequestException("INVALID_POLICY_KEY", "Policy key must match ^[a-z0-9][a-z0-9._-]{2,78}$.");
        }
        if (name == null || name.isBlank() || name.length() > 160) {
            throw new BadRequestException("INVALID_POLICY_NAME", "Policy name is required (<= 160 chars).");
        }
        if (scope == null) {
            throw new BadRequestException("INVALID_POLICY_SCOPE", "Policy scope is required.");
        }
    }

    public String validateAndSerializeRules(List<PolicyDtos.RuleSpec> rules) {
        if (rules == null || rules.isEmpty()) {
            throw new BadRequestException("EMPTY_POLICY_RULES", "A policy version must include at least 1 typed rule.");
        }
        if (rules.size() > MAX_RULES_PER_VERSION) {
            throw new BadRequestException("TOO_MANY_POLICY_RULES",
                    "Policy rules exceed safety limit (" + MAX_RULES_PER_VERSION + ").");
        }

        Set<String> seenCodes = new LinkedHashSet<>();
        for (int i = 0; i < rules.size(); i++) {
            PolicyDtos.RuleSpec r = rules.get(i);
            if (r == null || !registry.supports(r.ruleType())) {
                throw new BadRequestException("UNSUPPORTED_RULE_TYPE",
                        "Unsupported or unknown ruleType at index " + i + ": " + (r != null ? r.ruleType() : "null"));
            }
            var def = registry.getRequired(r.ruleType());

            String code = (r.ruleCode() != null && !r.ruleCode().isBlank())
                    ? r.ruleCode().trim()
                    : def.defaultRuleCode() + "-" + (i + 1);
            if (!SAFE_CODE.matcher(code).matches()) {
                throw new BadRequestException("INVALID_RULE_CODE", "Unsafe ruleCode format: " + code);
            }
            if (!seenCodes.add(code)) {
                throw new BadRequestException("DUPLICATE_RULE_CODE", "Duplicate ruleCode in policy version: " + code);
            }

            if (r.operator() == null || !def.allowedOperators().contains(r.operator())) {
                throw new BadRequestException("UNSUPPORTED_OPERATOR",
                        "Operator " + r.operator() + " is not allowed for ruleType " + r.ruleType());
            }

            validateThresholdValue(def.valueType(), r.thresholdValue(), r.ruleType());
        }

        try {
            String json = objectMapper.writeValueAsString(rules);
            if (json.getBytes(StandardCharsets.UTF_8).length > MAX_PAYLOAD_BYTES) {
                throw new BadRequestException("POLICY_PAYLOAD_TOO_LARGE",
                        "Serialized rule payload exceeds " + MAX_PAYLOAD_BYTES + " bytes.");
            }
            return json;
        } catch (BadRequestException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new BadRequestException("INVALID_RULE_PAYLOAD", "Could not serialize typed policy rules: " + ex.getMessage());
        }
    }

    private static void validateThresholdValue(PolicyRuleRegistry.ValueType type, Object val, String ruleType) {
        if (val == null) {
            throw new BadRequestException("MISSING_THRESHOLD_VALUE", "Rule " + ruleType + " requires thresholdValue.");
        }
        switch (type) {
            case INTEGER -> {
                if (!(val instanceof Number)) {
                    try {
                        Integer.parseInt(val.toString().trim());
                    } catch (Exception e) {
                        throw new BadRequestException("INVALID_INTEGER_THRESHOLD", ruleType + " requires an integer threshold.");
                    }
                }
            }
            case DECIMAL -> {
                if (!(val instanceof Number)) {
                    try {
                        Double.parseDouble(val.toString().trim());
                    } catch (Exception e) {
                        throw new BadRequestException("INVALID_DECIMAL_THRESHOLD", ruleType + " requires a decimal threshold.");
                    }
                }
            }
            case BOOLEAN -> {
                if (!(val instanceof Boolean)) {
                    String s = val.toString().trim().toLowerCase();
                    if (!"true".equals(s) && !"false".equals(s)) {
                        throw new BadRequestException("INVALID_BOOLEAN_THRESHOLD", ruleType + " requires boolean true/false.");
                    }
                }
            }
            case STRING_LIST -> {
                if (val instanceof Collection<?> col) {
                    if (col.isEmpty() || col.size() > MAX_LIST_ITEMS) {
                        throw new BadRequestException("INVALID_LIST_THRESHOLD",
                                ruleType + " requires 1.." + MAX_LIST_ITEMS + " string entries.");
                    }
                } else if (val instanceof String s) {
                    if (s.isBlank() || s.split(",").length > MAX_LIST_ITEMS) {
                        throw new BadRequestException("INVALID_LIST_THRESHOLD",
                                ruleType + " requires 1.." + MAX_LIST_ITEMS + " non-blank comma items.");
                    }
                } else {
                    throw new BadRequestException("INVALID_LIST_THRESHOLD", ruleType + " requires a list of strings.");
                }
            }
        }
    }

    public String sha256Hex(String payload) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(payload.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }
}
