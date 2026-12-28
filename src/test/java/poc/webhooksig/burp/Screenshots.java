package poc.webhooksig.burp;

import java.awt.Dimension;
import java.awt.image.BufferedImage;
import java.io.File;
import javax.imageio.ImageIO;
import javax.swing.JFrame;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import poc.webhooksig.Format;

/** Developer tool: draws the tab with synthetic requests. Arguments: look-and-feel class, name, folder, scale (optional, such as 1.5). */
final class Screenshots {
    public static void main(String[] a) throws Exception {
        SwingUtilities.invokeAndWait(() -> { try { UIManager.setLookAndFeel(a[0]); } catch (Exception e) { throw new IllegalStateException(e); } });
        long now = System.currentTimeMillis() / 1000;
        shot(a, "1-slack-valid", Format.SLACK, Samples.request(Format.SLACK, Samples.body(Format.SLACK), now - 20), true, 900, 640);
        shot(a, "2-standard-old", Format.STANDARD_WEBHOOKS, Samples.request(Format.STANDARD_WEBHOOKS, Samples.body(Format.STANDARD_WEBHOOKS), now - 9000), true, 900, 640);
        shot(a, "3-shopify-not-json", Format.SHOPIFY, Samples.request(Format.SHOPIFY, "[1,2,3]".getBytes(), 0), true, 900, 640);
        byte[] g = Samples.request(Format.GITHUB, Samples.body(Format.GITHUB), 0), longer = java.util.Arrays.copyOf(g, g.length + 2);
        longer[g.length] = '\r'; longer[g.length + 1] = '\n';
        shot(a, "4-github-mismatch-proven", Format.GITHUB, longer, true, 900, 700);
        shot(a, "5-stripe-no-secret", Format.STRIPE, Samples.request(Format.STRIPE, Samples.body(Format.STRIPE), now - 20), false, 900, 640);
        shot(a, "6-narrow", Format.STANDARD_WEBHOOKS, Samples.request(Format.STANDARD_WEBHOOKS, Samples.body(Format.STANDARD_WEBHOOKS), now - 20), true, 480, 760);
        shot(a, "7-short", Format.SLACK, Samples.request(Format.SLACK, Samples.body(Format.SLACK), now - 20), true, 640, 300);
        System.exit(0);
    }

    static void shot(String[] a, String name, Format f, byte[] raw, boolean secret, int w, int h) throws Exception {
        FakeBurp burp = new FakeBurp();
        new WebhookSignatureExtension().initialize(burp.api());
        SignatureEditor[] e = new SignatureEditor[1];
        JFrame[] frame = new JFrame[1];
        SwingUtilities.invokeAndWait(() -> {
            e[0] = burp.open();
            frame[0] = new JFrame();
            frame[0].add(e[0].uiComponent());
            frame[0].getContentPane().setPreferredSize(new Dimension(w, h));
            frame[0].pack();
            frame[0].setVisible(true);
            e[0].setRequestResponse(burp.message(raw));
            if (secret) { e[0].panel().secret.setText(Samples.secret(f)); e[0].panel().check.doClick(); }
        });
        Thread.sleep(700);
        BufferedImage[] image = new BufferedImage[1];
        SwingUtilities.invokeAndWait(() -> {
            double scale = a.length > 3 ? Double.parseDouble(a[3]) : 1;
            image[0] = new BufferedImage((int) (w * scale), (int) (h * scale), BufferedImage.TYPE_INT_RGB);
            java.awt.Graphics2D g = image[0].createGraphics();
            g.scale(scale, scale);
            frame[0].getContentPane().paint(g);
            frame[0].dispose();
            burp.unload.extensionUnloaded();
        });
        ImageIO.write(image[0], "png", new File(a[2], a[1] + "-" + name + ".png"));
        if (!burp.errors.isEmpty()) System.out.println(burp.errors);
    }
}
