package io.github.ronkatz72.fixfirst.sarif;

/**
 * Thrown when an input file is not a usable SARIF document.
 */
public class SarifParseException extends Exception {

    private static final long serialVersionUID = 1L;

    public SarifParseException(String message) {
        super(message);
    }

    public SarifParseException(String message, Throwable cause) {
        super(message, cause);
    }
}
