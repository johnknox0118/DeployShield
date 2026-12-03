package com.deployshield.scanner.rules;

import com.deployshield.finding.NormalizedFindingCandidate;
import com.deployshield.finding.SecretRedactor;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Multi-stage aware static analyzer for Dockerfiles.
 */
public final class DockerfileRuleDetector {

    private static final Pattern INSTRUCTION_PATTERN = Pattern.compile("^([A-Za-z]+)\\s+(.*)$");
    private static final Pattern FROM_AS_PATTERN = Pattern.compile("^(?:--platform=\\S+\\s+)?(\\S+)(?:\\s+[Aa][Ss]\\s+(\\S+))?.*$");
    private static final Pattern CHMOD_BROAD_PATTERN = Pattern.compile("(?i)\\bchmod\\s+(?:-[a-zA-Z]+\\s+)*(?:0?777|a\\+[rwx]*r[rwx]*w[rwx]*x|a=rwx)\\b");
    private static final Pattern PIPE_SHELL_PATTERN = Pattern.compile("(?i)\\b(curl|wget)\\b[^|]*\\|\\s*(?:sudo\\s+)?(?:ba|z|k|da)?sh\\b");
    private static final Pattern SENSITIVE_VAR_PATTERN = Pattern.compile("(?i)^(?!.*(?:PUBLIC|URL|HOST|PORT|FILE|PATH|DIR|ENABLED))([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|PRIVATE_KEY|API_KEY|ACCESS_KEY|CREDENTIAL)[A-Z0-9_]*)$");
    private static final Pattern KEY_EQ_VAL_PATTERN = Pattern.compile("^([A-Za-z_][A-Za-z0-9_]*)\\s*=\\s*(.+)$");
    private static final Pattern KEY_SPACE_VAL_PATTERN = Pattern.compile("^([A-Za-z_][A-Za-z0-9_]*)\\s+(.+)$");
    private static final Set<String> PLACEHOLDERS = Set.of("", "\"\"", "''", "changeme", "example", "placeholder", "your_token_here");

    private DockerfileRuleDetector() {
    }

    public static List<NormalizedFindingCandidate> analyze(String relativePath, String content) {
        List<NormalizedFindingCandidate> findings = new ArrayList<>();
        if (content == null || content.isBlank()) {
            return findings;
        }

        List<LogicalInstruction> instructions = parseInstructions(content);
        if (instructions.isEmpty()) {
            return findings;
        }

        List<StageState> stages = new ArrayList<>();
        StageState currentStage = null;

        for (LogicalInstruction inst : instructions) {
            String op = inst.keyword().toUpperCase(Locale.ROOT);
            String args = inst.arguments().trim();

            if ("FROM".equals(op)) {
                currentStage = handleFrom(relativePath, inst.startLine(), inst.endLine(), args, stages, findings);
                stages.add(currentStage);
                continue;
            }
            if (currentStage == null) {
                continue;
            }
            switch (op) {
                case "USER" -> {
                    currentStage.lastUserLine = inst.startLine();
                    currentStage.lastUserValue = args;
                }
                case "HEALTHCHECK" -> {
                    if (!args.toUpperCase(Locale.ROOT).startsWith("NONE")) {
                        currentStage.hasHealthcheck = true;
                    }
                }
                case "ADD" -> {
                    if (isRemoteAdd(args)) {
                        findings.add(buildCandidate(
                                "DS-DOCKER-004",
                                relativePath,
                                relativePath,
                                inst.startLine(),
                                inst.endLine(),
                                "ADD instruction downloads remote URL without checksum verification."
                        ));
                    }
                }
                case "RUN" -> {
                    if (CHMOD_BROAD_PATTERN.matcher(args).find()) {
                        findings.add(buildCandidate(
                                "DS-DOCKER-006",
                                relativePath,
                                relativePath,
                                inst.startLine(),
                                inst.endLine(),
                                "Broad world-writable chmod permission detected in RUN instruction."
                        ));
                    }
                    if (PIPE_SHELL_PATTERN.matcher(args).find()) {
                        findings.add(buildCandidate(
                                "DS-DOCKER-008",
                                relativePath,
                                relativePath,
                                inst.startLine(),
                                inst.endLine(),
                                "Remote download piped directly to shell interpreter in RUN instruction."
                        ));
                    }
                }
                case "ARG", "ENV" -> checkSensitiveBuildVar(op, args, relativePath, inst, findings);
                default -> { }
            }
        }

        if (!stages.isEmpty()) {
            StageState finalStage = stages.getLast();
            if (!"scratch".equalsIgnoreCase(finalStage.baseImage)) {
                if (finalStage.lastUserValue != null && isRootUser(finalStage.lastUserValue)) {
                    findings.add(buildCandidate(
                            "DS-DOCKER-001",
                            relativePath,
                            relativePath,
                            finalStage.lastUserLine,
                            finalStage.lastUserLine,
                            "Final runtime stage explicitly runs as USER " + finalStage.lastUserValue + "."
                    ));
                } else if (finalStage.lastUserValue == null) {
                    findings.add(buildCandidate(
                            "DS-DOCKER-002",
                            relativePath,
                            relativePath,
                            finalStage.fromLine,
                            finalStage.fromLine,
                            "Final runtime stage '" + finalStage.stageName + "' does not specify a non-root USER."
                    ));
                }
                if (!finalStage.hasHealthcheck) {
                    findings.add(buildCandidate(
                            "DS-DOCKER-005",
                            relativePath,
                            relativePath,
                            finalStage.fromLine,
                            finalStage.fromLine,
                            "Final runtime stage does not define a HEALTHCHECK instruction."
                    ));
                }
            }
        }

        return findings;
    }

    private static StageState handleFrom(
            String relativePath,
            int startLine,
            int endLine,
            String args,
            List<StageState> priorStages,
            List<NormalizedFindingCandidate> findings
    ) {
        Matcher m = FROM_AS_PATTERN.matcher(args);
        String imageRef = m.matches() ? m.group(1) : args.split("\\s+")[0];
        String alias = (m.matches() && m.group(2) != null) ? m.group(2) : "stage-" + priorStages.size();

        boolean isScratch = "scratch".equalsIgnoreCase(imageRef);
        boolean isPriorStageAlias = priorStages.stream()
                .anyMatch(s -> s.stageName.equalsIgnoreCase(imageRef));

        if (!isScratch && !isPriorStageAlias && !imageRef.contains("$") && isUnpinnedOrLatest(imageRef)) {
            findings.add(buildCandidate(
                    "DS-DOCKER-003",
                    relativePath,
                    relativePath,
                    startLine,
                    endLine,
                    "FROM references unpinned or :latest base image '" + imageRef + "'."
            ));
        }
        return new StageState(alias, imageRef, startLine);
    }

    private static boolean isUnpinnedOrLatest(String imageRef) {
        if (imageRef.contains("@sha256:")) {
            return false;
        }
        int lastSlash = imageRef.lastIndexOf('/');
        int colon = imageRef.lastIndexOf(':');
        if (colon <= lastSlash) {
            return true;
        }
        String tag = imageRef.substring(colon + 1).trim().toLowerCase(Locale.ROOT);
        return tag.isEmpty() || "latest".equals(tag);
    }

    private static boolean isRootUser(String userArg) {
        String clean = userArg.trim().toLowerCase(Locale.ROOT);
        String uid = clean.contains(":") ? clean.substring(0, clean.indexOf(':')).trim() : clean;
        return "root".equals(uid) || "0".equals(uid);
    }

    private static boolean isRemoteAdd(String args) {
        for (String tok : args.split("\\s+")) {
            if (tok.startsWith("--")) {
                continue;
            }
            String lower = tok.toLowerCase(Locale.ROOT);
            if (lower.startsWith("http://") || lower.startsWith("https://")) {
                return true;
            }
        }
        return false;
    }

    private static void checkSensitiveBuildVar(
            String op,
            String args,
            String relativePath,
            LogicalInstruction inst,
            List<NormalizedFindingCandidate> findings
    ) {
        String[] pairs = KEY_EQ_VAL_PATTERN.matcher(args).matches()
                ? args.split("\\s+(?=[A-Za-z_][A-Za-z0-9_]*=)")
                : new String[]{args};
        for (String token : pairs) {
            Matcher eq = KEY_EQ_VAL_PATTERN.matcher(token.trim());
            Matcher sp = KEY_SPACE_VAL_PATTERN.matcher(token.trim());
            String varName = null;
            String val = null;
            if (eq.matches()) {
                varName = eq.group(1);
                val = eq.group(2);
            } else if (sp.matches()) {
                varName = sp.group(1);
                val = sp.group(2);
            }
            if (varName != null && val != null && SENSITIVE_VAR_PATTERN.matcher(varName).matches()) {
                String unquoted = val.trim().replaceAll("^['\"]|['\"]$", "").trim().toLowerCase(Locale.ROOT);
                if (!unquoted.startsWith("$") && !PLACEHOLDERS.contains(unquoted)) {
                    findings.add(buildCandidate(
                            "DS-DOCKER-007",
                            relativePath + ":" + varName,
                            relativePath,
                            inst.startLine(),
                            inst.endLine(),
                            SecretRedactor.formatRedactedSecretEvidence(
                                    "DS-DOCKER-007",
                                    op + " declares inline value for sensitive variable " + varName,
                                    relativePath,
                                    inst.startLine()
                            )
                    ));
                }
            }
        }
    }

    private static NormalizedFindingCandidate buildCandidate(
            String ruleId,
            String resource,
            String filePath,
            int startLine,
            int endLine,
            String evidence
    ) {
        StaticRuleDefinition def = StaticRuleCatalog.get(ruleId);
        return new NormalizedFindingCandidate(
                def.name(),
                def.description(),
                def.findingType(),
                def.defaultSeverity(),
                def.defaultSeverity().name(),
                StaticRuleCatalog.ENGINE_NAME + " v" + StaticRuleCatalog.ENGINE_VERSION,
                StaticRuleCatalog.ENGINE_NAME,
                StaticRuleCatalog.ENGINE_VERSION,
                def.ruleId(),
                resource,
                filePath,
                startLine,
                endLine,
                null,
                def.ruleId(),
                null,
                null,
                null,
                false,
                evidence,
                def.remediation(),
                List.of(),
                def.limitations()
        );
    }

    private static List<LogicalInstruction> parseInstructions(String content) {
        String[] rawLines = content.split("\\r?\\n");
        List<LogicalInstruction> out = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        int startLine = -1;

        for (int i = 0; i < rawLines.length; i++) {
            String trimmed = rawLines[i].trim();
            if (current.isEmpty()) {
                if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                    continue;
                }
                startLine = i + 1;
            }
            if (trimmed.startsWith("#") && !current.isEmpty()) {
                continue;
            }
            boolean continues = trimmed.endsWith("\\");
            String part = continues ? trimmed.substring(0, trimmed.length() - 1) : trimmed;
            if (!current.isEmpty()) {
                current.append(' ');
            }
            current.append(part.trim());

            if (!continues || i == rawLines.length - 1) {
                Matcher m = INSTRUCTION_PATTERN.matcher(current.toString().trim());
                if (m.matches()) {
                    out.add(new LogicalInstruction(m.group(1), m.group(2), startLine, i + 1));
                }
                current.setLength(0);
                startLine = -1;
            }
        }
        return out;
    }

    private record LogicalInstruction(String keyword, String arguments, int startLine, int endLine) {}

    private static final class StageState {
        final String stageName;
        final String baseImage;
        final int fromLine;
        Integer lastUserLine;
        String lastUserValue;
        boolean hasHealthcheck;

        StageState(String stageName, String baseImage, int fromLine) {
            this.stageName = stageName;
            this.baseImage = baseImage;
            this.fromLine = fromLine;
        }
    }
}
