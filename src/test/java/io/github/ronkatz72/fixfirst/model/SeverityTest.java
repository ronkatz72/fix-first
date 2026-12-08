package io.github.ronkatz72.fixfirst.model;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.junit.jupiter.api.Assertions.assertEquals;

class SeverityTest {

    @ParameterizedTest
    @CsvSource({
            "10.0, CRITICAL",
            "9.0,  CRITICAL",
            "8.9,  HIGH",
            "7.0,  HIGH",
            "6.9,  MEDIUM",
            "4.0,  MEDIUM",
            "3.9,  LOW",
            "0.1,  LOW",
            "0.0,  INFO"
    })
    void mapsScoresLikeGithubCodeScanning(double score, Severity expected) {
        assertEquals(expected, Severity.fromScore(score));
    }

    @ParameterizedTest
    @CsvSource(value = {
            "error,   HIGH",
            "ERROR,   HIGH",
            "warning, MEDIUM",
            "note,    LOW",
            "none,    INFO",
            "bogus,   MEDIUM",
            "NULL,    MEDIUM"
    }, nullValues = "NULL")
    void mapsSarifLevels(String level, Severity expected) {
        assertEquals(expected, Severity.fromSarifLevel(level));
    }
}
