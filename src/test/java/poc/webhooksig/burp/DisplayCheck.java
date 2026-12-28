package poc.webhooksig.burp;

import java.awt.CardLayout;
import java.awt.Color;
import java.util.ArrayList;
import java.util.List;
import javax.swing.JFrame;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import javax.swing.text.DefaultHighlighter.DefaultHighlightPainter;
import poc.webhooksig.Format;

/** Checks that need a screen: hidden tabs, theme changes and very small panes. Opens a window briefly. */
public final class DisplayCheck {
    static boolean failed;
    static void result(boolean ok, String s) { if (!ok) failed = true; System.out.println((ok ? "  ok    " : "  FAIL  ") + s); }

    public static void main(String[] a) throws Exception {
        List<Throwable> uncaught = java.util.Collections.synchronizedList(new ArrayList<>());
        Thread.setDefaultUncaughtExceptionHandler((t, e) -> uncaught.add(e));
        FakeBurp burp = new FakeBurp();
        new WebhookSignatureExtension().initialize(burp.api());
        byte[] raw = Samples.request(Format.STRIPE, Samples.body(Format.STRIPE), UiTests.now());
        CardLayout cards = new CardLayout();
        JFrame[] f = new JFrame[1];
        SignatureEditor[] e = new SignatureEditor[2];
        SwingUtilities.invokeAndWait(() -> {
            f[0] = new JFrame("Display check");
            f[0].getContentPane().setLayout(cards);
            for (int i = 0; i < 2; i++) { e[i] = burp.open(); f[0].getContentPane().add(e[i].uiComponent(), "" + i); e[i].setRequestResponse(burp.message(raw)); }
            f[0].setSize(800, 600);
            f[0].setVisible(true);
        });
        UiTests.settle(e[0]); UiTests.settle(e[1]);
        SwingUtilities.invokeAndWait(() -> { e[0].panel().secret.setText(Samples.secret(Format.STRIPE)); e[0].panel().check.doClick(); });
        UiTests.settle(e[0]);
        result(UiTests.edt(() -> e[1].panel().signature.headline()).equals("Not checked"), "a hidden tab does no work when a secret is entered elsewhere");
        SwingUtilities.invokeAndWait(() -> cards.show(f[0].getContentPane(), "1"));
        Thread.sleep(200); UiTests.settle(e[1]);
        result(UiTests.edt(() -> e[1].panel().signature.headline()).equals("Valid"), "it checks again as soon as it is shown");

        Color before = UiTests.edt(() -> ((DefaultHighlightPainter) e[1].panel().request.getHighlighter().getHighlights()[0].getPainter()).getColor());
        SwingUtilities.invokeAndWait(() -> {
            for (String k : List.of("TextArea.background", "Panel.background")) UIManager.put(k, new Color(0x2B2B2B));
            for (String k : List.of("TextArea.foreground", "Label.foreground")) UIManager.put(k, Color.LIGHT_GRAY);
            SwingUtilities.updateComponentTreeUI(f[0]);
        });
        Thread.sleep(200);
        Color after = UiTests.edt(() -> ((DefaultHighlightPainter) e[1].panel().request.getHighlighter().getHighlights()[0].getPainter()).getColor());
        result(before.equals(new Palette(false).signed()) && after.equals(new Palette(true).signed()), "highlight colours follow a theme change");

        for (int[] s : new int[][] {{300, 120}, {40, 40}, {1600, 1000}, {480, 300}}) { SwingUtilities.invokeAndWait(() -> { f[0].setSize(s[0], s[1]); f[0].validate(); }); Thread.sleep(80); }
        SwingUtilities.invokeAndWait(burp.unload::extensionUnloaded);
        SwingUtilities.invokeAndWait(() -> f[0].dispose());
        result(uncaught.isEmpty() && burp.errors.isEmpty(), "no errors while resizing and unloading " + uncaught + burp.errors);
        System.exit(failed ? 1 : 0);
    }
}
