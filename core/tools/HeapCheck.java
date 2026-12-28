import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import com.sun.management.HotSpotDiagnosticMXBean;
import poc.webhooksig.*;

/**
 * Counts copies of a synthetic secret in a dump of this program's own memory, then deletes the dump.
 * Usage: HeapCheck open|closed|collected. Each state needs its own run, because searching a dump
 * brings its contents back into memory.
 */
public final class HeapCheck {
    static final int MASK = 0x15; // keeps the plain secret out of this class and of the search code

    public static void main(String[] a) throws Exception {
        String state = a[0];
        byte[] masked = new byte[40];
        new java.util.Random(99).nextBytes(masked);
        for (int i = 0; i < masked.length; i++) masked[i] = (byte) (('a' + (masked[i] & 15)) ^ MASK);
        RequestBytes req = RequestBytes.parse(("POST / HTTP/1.1\r\nX-Hub-Signature-256: sha256=" + "0".repeat(64) + "\r\n\r\n{}").getBytes());

        char[] typed = new char[masked.length];
        for (int i = 0; i < typed.length; i++) typed[i] = (char) (masked[i] ^ MASK);
        Secret s = new Secret(typed);
        for (int i = 0; i < 50; i++) Verifier.verify(req, Format.GITHUB, s, 0, 300);
        if (!state.equals("open")) s.close();

        Path dir = Files.createTempDirectory("heapcheck"), f = dir.resolve("dump.hprof");
        byte[] d;
        try {
            ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class).dumpHeap(f.toString(), state.equals("collected"));
            d = Files.readAllBytes(f);
        } finally {
            Files.deleteIfExists(f);
            Files.delete(dir);
        }
        // HMAC mixes the key with these two constants; either result gives the key away.
        int plain = count(d, masked, 0, 1) + count(d, masked, 0, 2);
        int internal = count(d, masked, 0x36, 1) + count(d, masked, 0x5c, 1);
        s.close();
        System.out.println(plain + " " + internal);
    }

    static int count(byte[] d, byte[] masked, int xor, int width) {
        int n = 0;
        for (int i = 0; i + width * masked.length <= d.length; i++) {
            int j = 0;
            while (j < masked.length && d[i + width * j] == (byte) (masked[j] ^ MASK ^ xor) && (width == 1 || d[i + 2 * j + 1] == 0)) j++;
            if (j == masked.length) n++;
        }
        return n;
    }
}
