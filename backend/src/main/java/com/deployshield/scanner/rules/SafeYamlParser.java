package com.deployshield.scanner.rules;

import java.util.ArrayList;
import java.util.List;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.error.YAMLException;

/**
 * Bounded safe YAML parser using SnakeYAML SafeConstructor to prevent arbitrary object instantiation,
 * alias amplification bombs, and deep recursion attacks.
 */
public final class SafeYamlParser {

    private static final int MAX_YAML_BYTES = 2 * 1024 * 1024;
    private static final int MAX_ALIASES = 25;
    private static final int MAX_NESTING_DEPTH = 30;

    private SafeYamlParser() {
    }

    public record ParseOutcome(List<Object> documents, String errorMessage) {
        public boolean success() {
            return errorMessage == null;
        }
    }

    public static ParseOutcome parseAll(String content) {
        if (content == null || content.isBlank()) {
            return new ParseOutcome(List.of(), null);
        }
        if (content.length() > MAX_YAML_BYTES) {
            return new ParseOutcome(List.of(), "YAML file exceeds static parser size limit (2 MB).");
        }
        LoaderOptions options = new LoaderOptions();
        options.setAllowDuplicateKeys(false);
        options.setMaxAliasesForCollections(MAX_ALIASES);
        options.setNestingDepthLimit(MAX_NESTING_DEPTH);
        options.setProcessComments(false);
        options.setCodePointLimit(MAX_YAML_BYTES);

        Yaml yaml = new Yaml(new SafeConstructor(options));
        List<Object> docs = new ArrayList<>();
        try {
            for (Object doc : yaml.loadAll(content)) {
                if (doc != null) {
                    docs.add(doc);
                }
            }
            return new ParseOutcome(docs, null);
        } catch (YAMLException ex) {
            String msg = ex.getMessage() != null ? ex.getMessage().replaceAll("[\\r\\n]+", " ") : "Malformed YAML syntax";
            if (msg.length() > 220) {
                msg = msg.substring(0, 217) + "...";
            }
            return new ParseOutcome(List.of(), "Malformed YAML could not be parsed safely: " + msg);
        }
    }
}
