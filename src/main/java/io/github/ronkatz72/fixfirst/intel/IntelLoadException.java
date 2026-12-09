package io.github.ronkatz72.fixfirst.intel;

/**
 * Thrown when a KEV or EPSS data file cannot be used.
 */
public class IntelLoadException extends Exception {

    private static final long serialVersionUID = 1L;

    public IntelLoadException(String message) {
        super(message);
    }

    public IntelLoadException(String message, Throwable cause) {
        super(message, cause);
    }
}
