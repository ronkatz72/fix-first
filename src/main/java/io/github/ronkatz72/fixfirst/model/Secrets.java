package io.github.ronkatz72.fixfirst.model;

import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Severity for leaked secrets when the scanner does not provide one.
 *
 * <p>Secret scanners such as Gitleaks write SARIF without a {@code level} or a score, which
 * would otherwise make every leaked credential a "medium" finding. A leaked credential is
 * almost always urgent, so:
 * <ul>
 *   <li>credentials with immediate, broad blast radius (cloud provider keys, private keys,
 *       source-control tokens) are {@link Severity#CRITICAL}</li>
 *   <li>any other secret is {@link Severity#HIGH}</li>
 * </ul>
 *
 * <p>This is a heuristic based on rule ids. These scanners do not check whether a secret is
 * still valid, so a revoked key is ranked the same as a live one. That is the right mistake
 * to make: reviewing a dead key costs minutes, missing a live one can cost far more.
 */
public final class Secrets {

    private static final Set<String> SECRET_SCANNERS = Set.of(
            "gitleaks", "trufflehog", "detect-secrets", "ggshield", "gitguardian");

    private static final Set<String> SECRET_TAGS = Set.of("secret", "secrets");

    /** Rule id fragments for credentials that give direct access to infrastructure or code. */
    private static final List<String> CRITICAL_KINDS = List.of(
            "aws", "gcp", "google-cloud", "azure", "private-key", "privatekey",
            "github", "gitlab");

    private Secrets() {
    }

    /**
     * True when the finding comes from a dedicated secret scanner, or its rule is tagged as a
     * secret.
     */
    public static boolean isSecretFinding(String tool, Iterable<String> tags) {
        String name = tool.toLowerCase(Locale.ROOT);
        for (String scanner : SECRET_SCANNERS) {
            if (name.contains(scanner)) {
                return true;
            }
        }
        for (String tag : tags) {
            if (tag != null && SECRET_TAGS.contains(tag.strip().toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    public static Severity severityFor(String ruleId) {
        String id = ruleId.toLowerCase(Locale.ROOT);
        for (String kind : CRITICAL_KINDS) {
            if (id.contains(kind)) {
                return Severity.CRITICAL;
            }
        }
        return Severity.HIGH;
    }
}
