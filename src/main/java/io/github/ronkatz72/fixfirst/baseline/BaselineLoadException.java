package io.github.ronkatz72.fixfirst.baseline;

/** A --baseline file that cannot be used. The message says why, for the person running it. */
public final class BaselineLoadException extends Exception {

    private static final long serialVersionUID = 1L;

    public BaselineLoadException(String message) {
        super(message);
    }

    public BaselineLoadException(String message, Throwable cause) {
        super(message, cause);
    }
}
