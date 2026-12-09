package io.github.ronkatz72.fixfirst.model;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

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
 *
 * <h2>Matching</h2>
 * Names and rule ids are split into words on every character that is not a letter or digit,
 * then compared word by word, never as raw substrings:
 * <ul>
 *   <li>a scanner name must appear as whole words, so "gitleaks" matches "gitleaks" and
 *       "Gitleaks v8" but not "notgitleaksish"</li>
 *   <li>a one-word credential kind must start a word. This covers both rule id styles in use:
 *       Gitleaks {@code aws-access-token} (word "aws") and TruffleHog {@code GitHubOauth2}
 *       (word "githuboauth2" starts with "github"), while "laws" or "rawsql" do not match "aws"</li>
 *   <li>a multi-word kind must appear as consecutive whole words, as in {@code private-key};
 *       the camel-case form {@code PrivateKey} is one word and listed separately</li>
 * </ul>
 */
public final class Secrets {

    private static final Pattern NON_ALPHANUMERIC = Pattern.compile("[^a-z0-9]+");

    /** Scanner names as whole words. "detect-secrets" is two words, so it is a phrase. */
    private static final List<List<String>> SECRET_SCANNERS = List.of(
            List.of("gitleaks"),
            List.of("trufflehog"),
            List.of("detect", "secrets"),
            List.of("ggshield"),
            List.of("gitguardian"));

    private static final Set<String> SECRET_TAGS = Set.of("secret", "secrets");

    /**
     * Credentials that give direct access to infrastructure or code. Single words match the
     * start of a word; phrases must appear as consecutive whole words.
     */
    private static final List<List<String>> CRITICAL_KINDS = List.of(
            List.of("aws"),
            List.of("gcp"),
            List.of("google", "cloud"),
            List.of("azure"),
            List.of("private", "key"),
            List.of("privatekey"),
            List.of("github"),
            List.of("gitlab"));

    private Secrets() {
    }

    /**
     * True when the finding comes from a dedicated secret scanner, or its rule is tagged as a
     * secret. Null arguments are treated as empty.
     */
    public static boolean isSecretFinding(String tool, Iterable<String> tags) {
        List<String> toolWords = words(tool);
        for (List<String> scanner : SECRET_SCANNERS) {
            if (containsPhrase(toolWords, scanner)) {
                return true;
            }
        }
        if (tags != null) {
            for (String tag : tags) {
                if (tag != null && SECRET_TAGS.contains(tag.strip().toLowerCase(Locale.ROOT))) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Severity for a secret finding based on its rule id. A null or empty id gives HIGH.
     */
    public static Severity severityFor(String ruleId) {
        List<String> idWords = words(ruleId);
        for (List<String> kind : CRITICAL_KINDS) {
            boolean match = kind.size() == 1
                    ? idWords.stream().anyMatch(word -> word.startsWith(kind.get(0)))
                    : containsPhrase(idWords, kind);
            if (match) {
                return Severity.CRITICAL;
            }
        }
        return Severity.HIGH;
    }

    static List<String> words(String text) {
        if (text == null || text.isBlank()) {
            return List.of();
        }
        return Arrays.stream(NON_ALPHANUMERIC.split(text.toLowerCase(Locale.ROOT)))
                .filter(word -> !word.isEmpty())
                .toList();
    }

    private static boolean containsPhrase(List<String> words, List<String> phrase) {
        for (int start = 0; start + phrase.size() <= words.size(); start++) {
            if (words.subList(start, start + phrase.size()).equals(phrase)) {
                return true;
            }
        }
        return false;
    }
}
