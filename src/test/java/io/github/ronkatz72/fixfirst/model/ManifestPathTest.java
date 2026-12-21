package io.github.ronkatz72.fixfirst.model;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ManifestPathTest {

    @ParameterizedTest
    @CsvSource({
            "pom.xml,                              pom.xml",
            "/pom.xml,                             pom.xml",
            "./pom.xml,                            pom.xml",
            "././app/pom.xml,                      app/pom.xml",
            "app\\pom.xml,                         app/pom.xml",
            "file:///builds/example/pom.xml,       builds/example/pom.xml",
            "FILE:///builds/example/pom.xml,       builds/example/pom.xml",
            "file:///C:/work/pom.xml,              C:/work/pom.xml",
            "file://pom.xml,                       pom.xml",
            "'',                                   ''"
    })
    void givesTheSamePathForTheWaysScannersWriteIt(String uri, String expected) {
        assertEquals(expected, ManifestPath.normalize(uri));
    }
}
