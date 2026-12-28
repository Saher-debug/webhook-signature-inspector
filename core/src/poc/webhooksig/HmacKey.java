package poc.webhooksig;

import java.io.NotSerializableException;
import java.io.ObjectOutputStream;
import java.util.Arrays;
import javax.crypto.SecretKey;

/**
 * An HMAC key that can be overwritten. The JDK's SecretKeySpec keeps a private copy that callers
 * cannot clear, so it is not used.
 */
final class HmacKey implements SecretKey, AutoCloseable {
    private static final long serialVersionUID = 1L;

    private final transient byte[] bytes;
    private transient boolean destroyed;

    /** Takes ownership of the array; it is overwritten by close(). */
    HmacKey(byte[] bytes) { this.bytes = bytes; }

    @Override public String getAlgorithm() { return "HmacSHA256"; }
    @Override public String getFormat() { return "RAW"; }
    @Override public byte[] getEncoded() { return destroyed ? null : bytes.clone(); }
    @Override public void destroy() { Arrays.fill(bytes, (byte) 0); destroyed = true; }
    @Override public boolean isDestroyed() { return destroyed; }
    @Override public void close() { destroy(); }
    @Override public String toString() { return "HmacKey[hidden]"; }

    private void writeObject(ObjectOutputStream out) throws NotSerializableException {
        throw new NotSerializableException("HmacKey");
    }
}
