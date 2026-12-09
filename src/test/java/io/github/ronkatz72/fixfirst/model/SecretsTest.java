package io.github.ronkatz72.fixfirst.model;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SecretsTest {

    @ParameterizedTest
    @CsvSource({
            "aws-access-token,         CRITICAL",
            "gcp-api-key,              CRITICAL",
            "azure-ad-client-secret,   CRITICAL",
            "private-key,              CRITICAL",
            "github-pat,               CRITICAL",
            "gitlab-pat,               CRITICAL",
            "slack-webhook-url,        HIGH",
            "generic-api-key,          HIGH",
            "stripe-access-token,      HIGH",
            "GitHubOauth2,             CRITICAL",
            "PrivateKey,               CRITICAL",
            "AWS,                      CRITICAL",
            "GCPApplicationDefaultCredentials, CRITICAL",
            "Slack,                    HIGH",
            "FooPrivateKey,            CRITICAL",
            "SnowflakePrivateKey,      CRITICAL",
            "GoogleCloudServiceAccount, CRITICAL"
    })
    void ranksByCredentialType(String ruleId, Severity expected) {
        assertEquals(expected, Secrets.severityFor(ruleId));
    }

    @Test
    void recognizesSecretScannersByName() {
        assertTrue(Secrets.isSecretFinding("gitleaks", List.of()));
        assertTrue(Secrets.isSecretFinding("TruffleHog OSS", List.of()));
        assertTrue(Secrets.isSecretFinding("detect-secrets", List.of()));
        assertFalse(Secrets.isSecretFinding("Semgrep OSS", List.of()));
    }

    @Test
    void recognizesSecretTags() {
        assertTrue(Secrets.isSecretFinding("Semgrep OSS", List.of("security", "secrets")));
        assertFalse(Secrets.isSecretFinding("Semgrep OSS", List.of("security", "secret-sauce")));
    }

    @ParameterizedTest
    @CsvSource({
            "laws-firm-api-key",
            "rawsql-connection-string",
            "keyprivate-token",
            "my-gcloud-thing",
            "hubgit-token",
            "awsome-token",
            "git-labels-token"
    })
    void doesNotMatchKindsInsideOtherWords(String ruleId) {
        assertEquals(Severity.HIGH, Secrets.severityFor(ruleId));
    }

    @Test
    void scannerNamesMatchWholeWordsOnly() {
        assertTrue(Secrets.isSecretFinding("Gitleaks v8", List.of()));
        assertTrue(Secrets.isSecretFinding("TruffleHog", List.of()), "camel case: truffle + hog");
        assertFalse(Secrets.isSecretFinding("notgitleaksish", List.of()));
        assertFalse(Secrets.isSecretFinding("detect", List.of()), "half of a two-word name is not enough");
    }

    @Test
    void nullsAreTreatedAsEmpty() {
        assertFalse(Secrets.isSecretFinding(null, null));
        assertEquals(Severity.HIGH, Secrets.severityFor(null));
        assertEquals(Severity.HIGH, Secrets.severityFor(""));
    }

    @Test
    void splitsOnAnyNonAlphanumericCharacter() {
        assertEquals(List.of("aws", "access", "token"), Secrets.words("AWS_access-token"));
        assertEquals(List.of(), Secrets.words("  "));
    }

    @Test
    void splitsCamelCaseAndKeepsAcronymsTogether() {
        assertEquals(List.of("git", "hub", "oauth2"), Secrets.words("GitHubOauth2"));
        assertEquals(List.of("gcp", "application"), Secrets.words("GCPApplication"));
        assertEquals(List.of("foo", "private", "key"), Secrets.words("FooPrivateKey"));
    }
}
