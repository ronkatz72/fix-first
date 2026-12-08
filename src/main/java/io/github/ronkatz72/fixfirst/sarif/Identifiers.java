package io.github.ronkatz72.fixfirst.sarif;

import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Extracts CWE and CVE identifiers from the free-form text that scanners put in rule ids,
 * tags and messages. Each scanner does this differently, for example:
 * <ul>
 *   <li>Semgrep: tag {@code "CWE-89: Improper Neutralization of Special Elements..."}</li>
 *   <li>CodeQL: tag {@code "external/cwe/cwe-089"}</li>
 *   <li>Trivy: rule id {@code "CVE-2021-44228"}</li>
 * </ul>
 */
final class Identifiers {

    private static final Pattern CWE = Pattern.compile("\\bcwe[-/](\\d{1,5})\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern CVE = Pattern.compile("\\bcve-(\\d{4})-(\\d{4,7})\\b", Pattern.CASE_INSENSITIVE);

    private Identifiers() {
    }

    static Set<String> cwes(Iterable<String> texts) {
        Set<String> found = new TreeSet<>();
        for (String text : texts) {
            if (text == null) {
                continue;
            }
            Matcher m = CWE.matcher(text);
            while (m.find()) {
                // CodeQL pads with zeros ("cwe-089"); normalize to "CWE-89".
                found.add("CWE-" + Integer.parseInt(m.group(1)));
            }
        }
        return found;
    }

    static Set<String> cves(Iterable<String> texts) {
        Set<String> found = new TreeSet<>();
        for (String text : texts) {
            if (text == null) {
                continue;
            }
            Matcher m = CVE.matcher(text);
            while (m.find()) {
                found.add(m.group().toUpperCase(Locale.ROOT));
            }
        }
        return found;
    }
}
