package com.deployshield.policy;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Deterministic safe operator & value parsing helpers for typed Phase 8 rules.
 */
final class PolicyEvalMath {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private PolicyEvalMath() {}

    static long parseLong(String json) {
        if (json == null) return 0L;
        String t = cleanQuotes(json);
        return (long) Double.parseDouble(t);
    }

    static double parseDouble(String json) {
        if (json == null) return 0.0;
        return Double.parseDouble(cleanQuotes(json));
    }

    static boolean parseBool(String json) {
        if (json == null) return false;
        return Boolean.parseBoolean(cleanQuotes(json));
    }

    static List<String> parseStringList(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            if (json.trim().startsWith("[")) {
                List<String> raw = MAPPER.readValue(json, new TypeReference<List<String>>() {});
                return raw.stream().filter(s -> s != null && !s.isBlank()).map(String::trim).toList();
            }
        } catch (Exception ignored) {
        }
        String clean = cleanQuotes(json);
        List<String> out = new ArrayList<>();
        for (String p : clean.split(",")) {
            if (!p.isBlank()) out.add(p.trim());
        }
        return out;
    }

    static boolean evalNumber(double observed, PolicyOperator op, double threshold) {
        return switch (op) {
            case EQ -> Double.compare(observed, threshold) == 0;
            case NEQ -> Double.compare(observed, threshold) != 0;
            case LT -> observed < threshold;
            case LTE -> observed <= threshold;
            case GT -> observed > threshold;
            case GTE -> observed >= threshold;
            default -> false;
        };
    }

    static boolean evalBool(boolean observed, PolicyOperator op, boolean expected) {
        return switch (op) {
            case EQ -> observed == expected;
            case NEQ -> observed != expected;
            default -> false;
        };
    }

    static boolean listContainsIgnoreCase(List<String> list, String target) {
        if (target == null) return false;
        String norm = target.trim().toLowerCase(Locale.ROOT);
        for (String item : list) {
            if (norm.contains(item.toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    private static String cleanQuotes(String raw) {
        String s = raw.trim();
        if (s.length() >= 2 && s.startsWith("\"") && s.endsWith("\"")) {
            s = s.substring(1, s.length() - 1);
        }
        return s.trim();
    }
}
