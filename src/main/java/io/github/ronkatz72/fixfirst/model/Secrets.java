package io.github.ronkatz72.fixfirst.model;

import java.util.ArrayList;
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
 * Scanners name things in different styles: Gitleaks uses {@code aws-access-token}, TruffleHog
 * uses {@code GitHubOauth2} or {@code SnowflakePrivateKey}. To match all of them without raw
 * substring matching:
 * <ol>
 *   <li>the text is split into words on non-alphanumeric characters and on camel-case
 *       boundaries, keeping acronyms together ({@code GCPApplication} gives "gcp",
 *       "application"), then lower-cased</li>
 *   <li>a name matches when some run of consecutive words, joined, is exactly that name</li>
 * </ol>
 * So "github" matches {@code github-pat} (one word) and {@code GitHubOauth2} ("git" + "hub"),
 * "privatekey" matches {@code private-key}, {@code PrivateKey} and {@code FooPrivateKey}, while
 * {@code laws}, {@code rawsql} or {@code awsome} do not match "aws".
 */
public final class Secrets {

    /** Splits on non-alphanumerics, lower-to-upper transitions, and the end of an acronym. */
    private static final Pattern WORD_BOUNDARY = Pattern.compile(
            "[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])");

    /** Longest run of words joined to form one name ("detect"+"secrets", "google"+"cloud"). */
    private static final int MAX_RUN = 3;

    private static final List<String> SECRET_SCANNERS = List.of(
            "gitleaks", "trufflehog", "detectsecrets", "ggshield", "gitguardian");

    private static final Set<String> SECRET_TAGS = Set.of("secret", "secrets");

    /** Credentials that give direct access to infrastructure or code. */
    private static final List<String> CRITICAL_KINDS = List.of(
            "aws", "gcp", "googlecloud", "azure", "privatekey", "github", "gitlab");

    private Secrets() {
    }

    /**
     * True when the finding comes from a dedicated secret scanner, or its rule is tagged as a
     * secret. Null arguments are treated as empty.
     */
    public static boolean isSecretFinding(String tool, Iterable<String> tags) {
        if (matchesAny(words(tool), SECRET_SCANNERS)) {
            return true;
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
        return matchesAny(words(ruleId), CRITICAL_KINDS) ? Severity.CRITICAL : Severity.HIGH;
    }

    /**
     * Splits text into lower-case words on non-alphanumeric characters and camel-case
     * boundaries. Acronyms stay together: "GCPApplication" gives "gcp", "application".
     */
    static List<String> words(String text) {
        if (text == null || text.isBlank()) {
            return List.of();
        }
        List<String> words = new ArrayList<>();
        for (String word : WORD_BOUNDARY.split(text)) {
            if (!word.isEmpty()) {
                words.add(word.toLowerCase(Locale.ROOT));
            }
        }
        return words;
    }

    private static boolean matchesAny(List<String> words, List<String> names) {
        for (int start = 0; start < words.size(); start++) {
            StringBuilder joined = new StringBuilder();
            for (int end = start; end < words.size() && end < start + MAX_RUN; end++) {
                joined.append(words.get(end));
                if (names.contains(joined.toString())) {
                    return true;
                }
            }
        }
        return false;
    }
}
