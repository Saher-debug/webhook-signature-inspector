package poc.webhooksig.burp;

import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.KeyboardFocusManager;
import java.awt.Rectangle;
import java.awt.Robot;
import java.awt.event.KeyEvent;
import java.awt.image.BufferedImage;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPasswordField;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import javax.swing.plaf.FontUIResource;
import poc.webhooksig.Format;

/** Measures contrast, keyboard use, names for screen readers, and clipping at several sizes. Needs a screen. */
public final class AccessibilityCheck {
    static boolean failed;
    static void result(boolean ok, String s) { if (!ok) failed = true; System.out.println((ok ? "  ok    " : "  FAIL  ") + s); }

    static double luminance(Color c) {
        double[] v = {c.getRed() / 255.0, c.getGreen() / 255.0, c.getBlue() / 255.0};
        for (int i = 0; i < 3; i++) v[i] = v[i] <= .04045 ? v[i] / 12.92 : Math.pow((v[i] + .055) / 1.055, 2.4);
        return .2126 * v[0] + .7152 * v[1] + .0722 * v[2];
    }
    static double contrast(Color a, Color b) { double x = luminance(a), y = luminance(b); return (Math.max(x, y) + .05) / (Math.min(x, y) + .05); }
    static void ratio(String what, Color a, Color b, double need) { double r = contrast(a, b); result(r >= need, String.format(Locale.ENGLISH, "%s: %.1f to 1 (needs %.1f)", what, r, need)); }

    static List<Component> all(Container c) {
        List<Component> out = new ArrayList<>();
        for (Component x : c.getComponents()) { out.add(x); if (x instanceof Container k) out.addAll(all(k)); }
        return out;
    }

    static BufferedImage draw(Component c) {
        BufferedImage i = new BufferedImage(c.getWidth(), c.getHeight(), BufferedImage.TYPE_INT_RGB);
        c.paint(i.createGraphics());
        return i;
    }
    static boolean same(BufferedImage a, BufferedImage b) {
        if (a.getWidth() != b.getWidth() || a.getHeight() != b.getHeight()) return false;
        for (int y = 0; y < a.getHeight(); y++) for (int x = 0; x < a.getWidth(); x++) if (a.getRGB(x, y) != b.getRGB(x, y)) return false;
        return true;
    }

    static FakeBurp burp = new FakeBurp();
    static SignatureEditor editor;
    static JFrame frame;

    static void open(int w, int h, int font) throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            if (frame != null) frame.dispose();
            FontUIResource f = new FontUIResource(Font.SANS_SERIF, Font.PLAIN, font);
            for (String k : List.of("Label.font", "Button.font", "ComboBox.font", "PasswordField.font", "TextArea.font")) UIManager.put(k, f);
            editor = burp.open();
            frame = new JFrame("Accessibility check");
            frame.add(editor.uiComponent());
            frame.getContentPane().setPreferredSize(new Dimension(w, h));
            frame.pack();
            frame.setVisible(true);
            byte[] raw = Samples.request(Format.STANDARD_WEBHOOKS, Samples.body(Format.STANDARD_WEBHOOKS), UiTests.now());
            editor.setRequestResponse(burp.message(raw));
        });
        UiTests.settle(editor);
        SwingUtilities.invokeAndWait(() -> { editor.panel().secret.setText(Samples.secret(Format.STANDARD_WEBHOOKS)); editor.panel().check.doClick(); });
        UiTests.settle(editor);
        for (int i = 0; i < 6; i++) { Thread.sleep(40); SwingUtilities.invokeAndWait(() -> frame.validate()); }
    }

    /** Names of labels, buttons and wrapped texts that do not get the room they need. */
    static List<String> clipped() throws Exception {
        return UiTests.edt(() -> {
            List<String> bad = new ArrayList<>();
            for (Component c : all(editor.panel())) {
                if (!c.isShowing() || c instanceof JComboBox<?> || c.getParent() instanceof JComboBox<?>) continue;
                boolean relevant = c instanceof JLabel || c instanceof JButton || c instanceof WrapText || c instanceof PartsStrip || c instanceof JPasswordField;
                if (!relevant) continue;
                Dimension need = c.getPreferredSize();
                boolean wide = c instanceof JLabel || c instanceof JButton;
                Rectangle b = SwingUtilities.convertRectangle(c.getParent(), c.getBounds(), editor.panel());
                String name = c instanceof JLabel l ? l.getText() : c instanceof JButton j ? j.getText() : c.getClass().getSimpleName();
                if (wide && c.getWidth() < need.width || c.getHeight() < need.height || b.x + b.width > editor.panel().getWidth() || c instanceof JPasswordField && c.getWidth() < 80) bad.add(name);
            }
            return bad;
        });
    }

    public static void main(String[] a) throws Exception {
        new WebhookSignatureExtension().initialize(burp.api());

        System.out.println("Contrast (WCAG 2.2 AA: 4.5 for text, 3 for symbols and boundaries)");
        for (boolean dark : new boolean[] {false, true}) {
            Palette p = new Palette(dark);
            String n = dark ? "dark, " : "light, ";
            Color back = dark ? new Color(0x3C3F41) : new Color(0xF2F2F2), field = dark ? new Color(0x46494B) : Color.WHITE, text = dark ? new Color(0xBBBBBB) : Color.BLACK;
            ratio(n + "text on signed highlight", text, p.signed(), 4.5);
            ratio(n + "text on signature highlight", text, p.signature(), 4.5);
            for (Wording.Tone t : Wording.Tone.values()) {
                ratio(n + t.name().toLowerCase(Locale.ROOT) + " symbol against the background", p.tone(t), back, 3);
                ratio(n + t.name().toLowerCase(Locale.ROOT) + " mark inside its symbol", p.symbol(), p.tone(t), 3);
            }
            ratio(n + "legend box outline", p.tone(Wording.Tone.NEUTRAL), back, 3);
            ratio(n + "underline of signed text", p.signedLine(), field, 3);
            ratio(n + "underline of the signature", p.signatureLine(), field, 3);
        }

        System.out.println("Keyboard");
        open(900, 700, 13);
        Robot robot = new Robot();
        robot.setAutoDelay(15);
        SwingUtilities.invokeAndWait(() -> { frame.toFront(); editor.panel().secret.requestFocusInWindow(); });
        Thread.sleep(300);
        Component start = UiTests.edt(() -> KeyboardFocusManager.getCurrentKeyboardFocusManager().getFocusOwner());
        result(start == editor.panel().secret, "the secret field takes the focus");
        Set<Component> order = new LinkedHashSet<>();
        List<String> unseen = new ArrayList<>();
        boolean trapped = false, back = false;
        for (int i = 0; i < 40; i++) {
            Component c = UiTests.edt(() -> KeyboardFocusManager.getCurrentKeyboardFocusManager().getFocusOwner());
            if (i > 0 && c == start) { back = true; break; }
            if (!order.add(c)) { trapped = true; break; }
            if (c instanceof WrapText w) {
                BufferedImage with = UiTests.edt(() -> draw(w));
                robot.keyPress(KeyEvent.VK_TAB); robot.keyRelease(KeyEvent.VK_TAB); robot.waitForIdle(); Thread.sleep(40);
                if (same(with, UiTests.edt(() -> draw(w)))) unseen.add(w.getAccessibleContext().getAccessibleName());
            } else { robot.keyPress(KeyEvent.VK_TAB); robot.keyRelease(KeyEvent.VK_TAB); robot.waitForIdle(); Thread.sleep(40); }
        }
        result(!trapped && back, "Tab moves through every control and back again" + (trapped ? "; stuck after " + order.size() + " stops" : " (" + order.size() + " stops)"));
        result(!trapped && unseen.isEmpty(), "text that has the focus looks different" + (trapped ? "; not measured because the focus is stuck" : unseen.isEmpty() ? "" : "; no difference for " + unseen));
        SwingUtilities.invokeAndWait(() -> { editor.panel().clear.requestFocusInWindow(); });
        Thread.sleep(150);
        robot.keyPress(KeyEvent.VK_SPACE); robot.keyRelease(KeyEvent.VK_SPACE); robot.waitForIdle(); Thread.sleep(250);
        result(UiTests.edt(() -> KeyboardFocusManager.getCurrentKeyboardFocusManager().getFocusOwner()) == editor.panel().secret, "after clearing, the focus returns to the secret field");

        System.out.println("Names for screen readers");
        List<String> unnamed = UiTests.edt(() -> {
            List<String> bad = new ArrayList<>();
            for (Component c : all(editor.panel())) if (c.isShowing() && (c instanceof JButton || c instanceof JComboBox<?> || c instanceof JPasswordField || c instanceof JTextArea || c instanceof PartsStrip || c instanceof StatusRow)
                    && !(c.getParent() instanceof JComboBox<?>) && !(c.getParent() instanceof javax.swing.JScrollBar) && !c.getClass().getName().contains("plaf")) {
                String n = c.getAccessibleContext().getAccessibleName();
                if (n == null || n.isBlank()) bad.add(c.getClass().getSimpleName());
            }
            return bad;
        });
        result(unnamed.isEmpty(), "every control and text has a name" + (unnamed.isEmpty() ? "" : "; missing on " + unnamed));

        System.out.println("Clipping");
        for (int[] s : new int[][] {{900, 700, 13}, {480, 700, 13}, {360, 700, 13}, {900, 300, 13}, {900, 700, 20}, {600, 700, 20}, {900, 900, 28}}) {
            open(s[0], s[1], s[2]);
            List<String> bad = clipped();
            result(bad.isEmpty(), s[0] + " x " + s[1] + ", " + s[2] + " pt" + (bad.isEmpty() ? "" : "; clipped: " + bad));
        }
        SwingUtilities.invokeAndWait(() -> frame.dispose());
        burp.unload.extensionUnloaded();
        System.exit(failed ? 1 : 0);
    }
}
