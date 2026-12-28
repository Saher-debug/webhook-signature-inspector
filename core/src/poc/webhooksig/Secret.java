package poc.webhooksig;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CoderResult;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Holds a signing secret in memory until it is closed. It is never printed, logged, serialised or
 * written. docs/SECURITY-REVIEW.md describes what overwriting memory can and cannot do in Java.
 */
public final class Secret implements AutoCloseable {
    private final byte[] utf8;
    private boolean closed;

    /**
     * Encodes the characters as UTF-8. The caller's array is always overwritten, even on failure.
     *
     * @throws IllegalArgumentException if the text is not valid Unicode; the message never quotes it
     */
    public Secret(char[] chars) {
        // Room for the worst case, so the encoder never grows into a second, unwiped buffer.
        byte[] buffer = new byte[Math.multiplyExact(chars.length, 3)];
        try {
            ByteBuffer out = ByteBuffer.wrap(buffer);
            CoderResult r = StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(chars), out, true);
            if (r.isError()) throw new IllegalArgumentException("The secret is not valid Unicode text.");
            utf8 = Arrays.copyOf(buffer, out.position());
        } finally {
            Arrays.fill(buffer, (byte) 0);
            Arrays.fill(chars, '\0');
        }
    }

    /** The caller must overwrite the returned copy. */
    synchronized byte[] copy() {
        if (closed) throw new IllegalStateException("The secret has been cleared.");
        return utf8.clone();
    }

    synchronized boolean isEmpty() {
        if (closed) throw new IllegalStateException("The secret has been cleared.");
        return utf8.length == 0;
    }

    @Override public synchronized void close() {
        Arrays.fill(utf8, (byte) 0);
        closed = true;
    }

    @Override public String toString() { return "Secret[hidden]"; }
}
