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
            "stripe-access-token,      HIGH"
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
}
