package io.github.ronkatz72.fixfirst.model;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FindingTest {

    private static Finding withScore(Double score) {
        return new Finding("Test", "rule", Severity.HIGH, score, "msg", Location.UNKNOWN, Set.of(), Set.of(), false);
    }

    @ParameterizedTest
    @ValueSource(doubles = {0.0, 5.5, 10.0})
    void acceptsScoresInRange(double score) {
        assertEquals(score, withScore(score).securityScore().getAsDouble());
    }

    @ParameterizedTest
    @ValueSource(doubles = {-0.1, 10.1, 42.0, Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY})
    void rejectsScoresOutOfRange(double score) {
        assertThrows(IllegalArgumentException.class, () -> withScore(score));
    }

    @Test
    void missingScoreIsEmpty() {
        Finding f = withScore(null);
        assertTrue(f.securityScore().isEmpty());
    }

    @Test
    void nullFieldsGetSafeDefaults() {
        Finding f = new Finding(null, null, Severity.LOW, null, null, null, null, null, false);
        assertEquals("unknown", f.tool());
        assertEquals("unknown", f.ruleId());
        assertEquals("", f.message());
        assertEquals(Location.UNKNOWN, f.location());
        assertTrue(f.cwes().isEmpty());
        assertTrue(f.cves().isEmpty());
    }

    @Test
    void severityIsRequired() {
        assertThrows(NullPointerException.class,
                () -> new Finding("t", "r", null, null, "m", Location.UNKNOWN, Set.of(), Set.of(), false));
    }
}
