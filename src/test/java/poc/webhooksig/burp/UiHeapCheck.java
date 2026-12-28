package poc.webhooksig.burp;

import com.sun.management.HotSpotDiagnosticMXBean;
import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import javax.swing.SwingUtilities;
import poc.webhooksig.Format;

/** Types a synthetic secret key by key, checks a request, then searches this program's own memory. */
public final class UiHeapCheck {
    static final int MASK = 0x15;

    public static void main(String[] a) throws Exception {
        String state = a[0];
        byte[] masked = new byte[40];
        new java.util.Random(77).nextBytes(masked);
        for (int i = 0; i < 40; i++) masked[i] = (byte) (('a' + (masked[i] & 15)) ^ MASK);
        FakeBurp burp = new FakeBurp();
        new WebhookSignatureExtension().initialize(burp.api());
        SignatureEditor[] e = new SignatureEditor[1];
        SwingUtilities.invokeAndWait(() -> { e[0] = burp.open(); e[0].setRequestResponse(burp.message(Samples.request(Format.GITHUB, "{}".getBytes(), 0))); });
        UiTests.settle(e[0]);
        SwingUtilities.invokeAndWait(() -> {
            try {
                for (byte m : masked) e[0].panel().secret.getDocument().insertString(e[0].panel().secret.getDocument().getLength(), String.valueOf((char) (m ^ MASK)), null);
            } catch (javax.swing.text.BadLocationException x) { throw new IllegalStateException(x); }
            e[0].panel().check.doClick();
        });
        UiTests.settle(e[0]);
        if (state.equals("cleared")) SwingUtilities.invokeAndWait(() -> e[0].panel().clear.doClick());
        if (state.equals("unloaded")) burp.unload.extensionUnloaded();
        SwingUtilities.invokeAndWait(() -> { });
        Path dir = Files.createTempDirectory("uiheap"), f = dir.resolve("dump.hprof");
        byte[] d;
        try {
            ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class).dumpHeap(f.toString(), false);
            d = Files.readAllBytes(f);
        } finally { Files.deleteIfExists(f); Files.delete(dir); }
        int n = 0;
        for (int w = 1; w <= 2; w++) for (int i = 0; i + w * 40 <= d.length; i++) {
            int j = 0;
            while (j < 40 && d[i + w * j] == (byte) (masked[j] ^ MASK) && (w == 1 || d[i + 2 * j + 1] == 0)) j++;
            if (j == 40) n++;
        }
        boolean ok = state.equals("held") ? n > 0 : n == 0;
        System.out.println("  " + (ok ? "ok   " : "FAIL ") + " secret " + state + ": " + n + " plain copies on the heap" + (state.equals("held") ? " (control: must be found)" : ""));
        System.exit(ok ? 0 : 1);
    }
}
