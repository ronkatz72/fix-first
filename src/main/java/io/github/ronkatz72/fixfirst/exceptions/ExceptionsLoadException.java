package io.github.ronkatz72.fixfirst.exceptions;

/** An --exceptions file that cannot be used. The message says why, for the person running it. */
public final class ExceptionsLoadException extends Exception {

    private static final long serialVersionUID = 1L;

    public ExceptionsLoadException(String message) {
        super(message);
    }

    public ExceptionsLoadException(String message, Throwable cause) {
        super(message, cause);
    }
}
