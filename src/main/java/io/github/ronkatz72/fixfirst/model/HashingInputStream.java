package io.github.ronkatz72.fixfirst.model;

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Passes the bytes of a stream on and computes their SHA-256 on the way, so that the hash is
 * of the bytes a parser was given and not of a second read of the file, which could have
 * changed. Nothing is converted: a file with CRLF line ends is hashed with them.
 *
 * <p>A parser may stop before the end of its input, for example after the closing brace of a
 * JSON document, so {@link #drainToHex} reads the rest through the same digest. Closing this
 * stream does not close the stream under it: a parser closes its input when it is done, and the
 * rest still has to be read after that. Whoever opened the stream closes it.
 */
public final class HashingInputStream extends FilterInputStream {

    private final MessageDigest digest;
    private long count;

    public HashingInputStream(InputStream in) {
        super(in);
        try {
            this.digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            // Every Java runtime has SHA-256; the specification requires it.
            throw new IllegalStateException(e);
        }
    }

    @Override
    public int read() throws IOException {
        int b = super.read();
        if (b >= 0) {
            digest.update((byte) b);
            count++;
        }
        return b;
    }

    @Override
    public int read(byte[] buffer, int offset, int length) throws IOException {
        int n = super.read(buffer, offset, length);
        if (n > 0) {
            digest.update(buffer, offset, n);
            count += n;
        }
        return n;
    }

    /** Skipped bytes are read and hashed: the hash is of the whole stream. */
    @Override
    public long skip(long n) throws IOException {
        if (n <= 0) {
            return 0;
        }
        byte[] discard = new byte[(int) Math.min(n, 8192)];
        int read = read(discard, 0, discard.length);
        return Math.max(read, 0);
    }

    @Override
    public boolean markSupported() {
        return false;
    }

    @Override
    public void mark(int readLimit) {
    }

    @Override
    public void reset() throws IOException {
        throw new IOException("mark/reset not supported");
    }

    /** Does not close the stream under this one; see the class description. */
    @Override
    public void close() {
    }

    /** How many bytes have passed through so far. */
    public long count() {
        return count;
    }

    /**
     * Reads the rest of the stream and returns the SHA-256 of all of it in lower case
     * hexadecimal. Stops once more than {@code limit} bytes have passed, so that a stream that
     * does not end is not read for ever; the caller then checks {@link #count()} against its limit
     * and does not use the value.
     */
    public String drainToHex(long limit) throws IOException {
        byte[] buffer = new byte[8192];
        while (count <= limit && read(buffer, 0, buffer.length) >= 0) {
            // read() hashes and counts
        }
        return HexFormat.of().formatHex(digest.digest());
    }
}
