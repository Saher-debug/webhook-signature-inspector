package poc.webhooksig.burp;

import static java.nio.charset.StandardCharsets.UTF_8;
import static poc.webhooksig.Format.*;

import burp.api.montoya.http.message.HttpRequestResponse;
import java.awt.Component;
import java.awt.Container;
import java.lang.ref.WeakReference;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;
import javax.swing.JLabel;
import javax.swing.SwingUtilities;
import poc.webhooksig.Format;
import poc.webhooksig.Report;
import poc.webhooksig.RequestBytes;
import poc.webhooksig.Secret;
import poc.webhooksig.Verifier;

/** Tests of the tab against an imitation of Burp. They run without a display. */
public final class UiTests {
    static int passed, failed;
    interface T { void run() throws Exception; }
    static void test(String name, T t) {
        try { t.run(); passed++; System.out.println("  ok    " + name); }
        catch (Throwable e) { failed++; System.out.println("  FAIL  " + name + " -> " + e); e.printStackTrace(System.out); }
    }
    static void eq(Object want, Object got) { if (!Objects.equals(want, got)) throw new AssertionError("want <" + want + "> got <" + got + ">"); }
    static void yes(boolean b, String m) { if (!b) throw new AssertionError(m); }

    static long now() { return System.currentTimeMillis() / 1000; }
    static <V> V edt(Supplier<V> s) throws Exception {
        List<V> out = new ArrayList<>();
        SwingUtilities.invokeAndWait(() -> out.add(s.get()));
        return out.get(0);
    }
    static void edt(Runnable r) throws Exception { SwingUtilities.invokeAndWait(r); }

    /** One loaded extension with one open tab. */
    static final class Fixture {
        final FakeBurp burp = new FakeBurp();
        final SignatureEditor editor;
        Fixture() throws Exception { new WebhookSignatureExtension().initialize(burp.api()); editor = open(); }
        SignatureEditor open() throws Exception { return edt(burp::open); }
        void show(byte[] raw) throws Exception { show(burp.message(raw)); }
        void show(HttpRequestResponse m) throws Exception { edt(() -> editor.setRequestResponse(m)); settle(editor); }
        void secret(String s) throws Exception { edt(() -> { editor.panel().secret.setText(s); editor.panel().check.doClick(); }); settle(editor); }
        InspectorPanel p() { return editor.panel(); }
        String line(StatusRow r) throws Exception { return edt(() -> r.headline() + " | " + r.detail()); }
        void unload() { burp.unload.extensionUnloaded(); }
    }

    static void settle(SignatureEditor e) throws Exception {
        for (int i = 0; i < 1000; i++) {
            if (!edt(() -> e.panel().signature.headline().equals("Checking…"))) return;
            Thread.sleep(10);
        }
        throw new AssertionError("the check did not finish");
    }

    static boolean showsHtml(Component c) {
        if (c instanceof JLabel l && l.getClientProperty(javax.swing.plaf.basic.BasicHTML.propertyKey) != null) return true;
        if (c instanceof Container k) for (Component x : k.getComponents()) if (showsHtml(x)) return true;
        return false;
    }

    static Report verify(Format f, byte[] raw, long now) {
        try (Secret s = new Secret(Samples.secret(f).toCharArray())) { return Verifier.verify(RequestBytes.parse(raw), f, s, now, 300); }
    }

    public static void main(String[] a) throws Exception {
        System.out.println("Java " + Runtime.version().feature() + ", locale " + java.util.Locale.getDefault());

        System.out.println("The highlighting tells the truth");
        for (Format f : Format.values()) test(Wording.name(f) + ": changing any one byte agrees with the marks", () -> {
            byte[] raw = Samples.request(f, Samples.body(f), 1_700_000_000);
            SignedMap map = SignedMap.of(raw, f);
            int signed = 0, free = 0;
            String head = new String(raw, 0, map.bodyStart(), java.nio.charset.StandardCharsets.ISO_8859_1);
            for (int i = 0; i < raw.length; i++) {
                int at = i;
                boolean marked = map.spans().stream().anyMatch(s -> at >= s.start() && at < s.end());
                byte[] changed = raw.clone();
                changed[i] ^= 1;
                if (marked) {
                    signed++;
                    yes(verify(f, changed, 1_700_000_000).signature() != Report.Signature.VALID, "marked byte " + i + " can change");
                } else {
                    // Unmarked text in the request line and in unrelated header values must be free to change.
                    int line = head.lastIndexOf('\n', i) + 1, end = head.indexOf('\r', line), colon = head.indexOf(": ", line);
                    String name = colon > 0 && colon < end ? head.substring(line, colon) : "";
                    boolean unrelated = i < head.indexOf('\r') || List.of("Host", "Content-Type", "X-GitHub-Event", "X-GitHub-Delivery", "X-Shopify-Topic").contains(name) && i > colon + 1 && i < end;
                    if (unrelated) { free++; eq(Report.Signature.VALID, verify(f, changed, 1_700_000_000).signature()); }
                }
            }
            yes(signed > 80 && free > 30, "too few bytes tested: " + signed + ", " + free);
        });
        test("the displayed parts, joined, produce the received signature for every valid fixture", () -> {
            int n = 0;
            for (String l : Files.readAllLines(Path.of(a[0], "differential.tsv"))) {
                String[] c = l.split("\t");
                if (!c[4].equals("true")) continue;
                Format f = Format.valueOf(c[1]);
                byte[] raw = Base64.getDecoder().decode(c[9]), key = Base64.getDecoder().decode(c[8]);
                if (f == STANDARD_WEBHOOKS) key = Base64.getDecoder().decode(new String(key, UTF_8).substring(6));
                SignedMap map = SignedMap.of(raw, f);
                byte[] mac = Samples.mac(key, map.assemble());
                String hex = java.util.HexFormat.of().formatHex(mac), b64 = Base64.getEncoder().encodeToString(mac);
                yes(map.spans().stream().filter(s -> s.kind() == SignedMap.Kind.SIGNATURE).map(s -> new String(raw, s.start(), s.end() - s.start(), UTF_8)).anyMatch(s -> s.equals(hex) || s.equals(b64)), "case " + c[0]);
                n++;
            }
            eq(3245, n);
        });
        test("highlight positions match the text shown", () -> {
            for (Format f : Format.values()) {
                byte[] raw = Samples.request(f, Samples.body(f), 1_700_000_000);
                RequestText t = RequestText.of(raw, SignedMap.of(raw, f));
                RequestText.Mark last = t.marks().get(t.marks().size() - 1);
                eq(new String(Samples.body(f), UTF_8), t.text().substring(last.start(), last.end()));
                if (f == SLACK) eq("1700000000", t.text().substring(t.marks().get(0).start(), t.marks().get(0).end()));
            }
        });
        test("repeated or missing headers are shown as missing, not guessed", () -> {
            Fixture x = new Fixture(); x.secret(Samples.secret(SLACK));
            byte[] raw = ("POST / HTTP/1.1\r\nX-Slack-Request-Timestamp: 1\r\nX-Slack-Request-Timestamp: 2\r\nX-Slack-Signature: v0=" + "a".repeat(64) + "\r\n\r\n{}").getBytes();
            x.show(raw); x.secret(Samples.secret(SLACK));
            yes(x.p().strip.describe().contains("timestamp missing or repeated"), x.p().strip.describe());
            yes(x.line(x.p().signature).startsWith("Not checked"), x.line(x.p().signature)); x.unload();
        });

        System.out.println("Results are separate");
        for (Format f : Format.values()) test(Wording.name(f) + ": valid sample", () -> {
            Fixture x = new Fixture(); x.show(Samples.request(f, Samples.body(f), now() - 5));
            yes(x.line(x.p().signature).startsWith("Not checked | Enter the signing secret"), x.line(x.p().signature));
            x.secret(Samples.secret(f));
            yes(x.line(x.p().signature).startsWith("Valid |"), x.line(x.p().signature));
            yes(x.line(x.p().freshness).startsWith(f == GITHUB || f == SHOPIFY ? "Unknown |" : "Recent |"), x.line(x.p().freshness));
            yes(x.line(x.p().payload).startsWith(f == SHOPIFY ? "Meets" : "No rule"), x.line(x.p().payload));
            eq(List.of(), x.burp.errors); x.unload();
        });
        test("valid but old; recent but forged; valid but breaks the payload rule", () -> {
            Fixture x = new Fixture(); x.show(Samples.request(SLACK, Samples.body(SLACK), now() - 9000)); x.secret(Samples.secret(SLACK));
            yes(x.line(x.p().signature).startsWith("Valid") && x.line(x.p().freshness).startsWith("Too old"), "old");
            byte[] forged = Samples.request(SLACK, Samples.body(SLACK), now()); forged[forged.length - 1] ^= 1; x.show(forged);
            yes(x.line(x.p().signature).startsWith("Does not match") && x.line(x.p().freshness).startsWith("Recent") && x.line(x.p().freshness).contains("No valid signature confirms"), "forged");
            Fixture y = new Fixture(); y.show(Samples.request(SHOPIFY, "[1]".getBytes(), 0)); y.secret(Samples.secret(SHOPIFY));
            yes(y.line(y.p().signature).startsWith("Valid") && y.line(y.p().payload).startsWith("Breaks"), "payload"); x.unload(); y.unload();
        });
        test("evidence appears only when proven", () -> {
            Fixture x = new Fixture(); byte[] g = Samples.request(GITHUB, "{}".getBytes(), 0), longer = Arrays.copyOf(g, g.length + 1); longer[g.length] = '\n';
            x.show(longer); x.secret(Samples.secret(GITHUB));
            yes(edt(() -> x.p().evidence.isVisible()) && x.line(x.p().evidence).contains("final LF is removed"), "missing evidence");
            x.secret("wrong"); yes(!edt(() -> x.p().evidence.isVisible()), "claims evidence"); yes(x.line(x.p().signature).contains("cause is not known"), "no neutral text"); x.unload();
        });
        test("a difference between Burp's raw request and its body value is reported", () -> {
            Fixture x = new Fixture(); byte[] raw = Samples.request(GITHUB, "{}".getBytes(), 0);
            x.show(x.burp.message(raw, "{ }".getBytes())); yes(x.line(x.p().body).startsWith("Burp's two views differ"), x.line(x.p().body)); x.unload();
        });

        System.out.println("Read-only and safe display");
        test("only the highlighted request uses a text area", () -> edt(() -> {
            InspectorPanel panel = new InspectorPanel(f -> {}, (f, s) -> {}, f -> {});
            eq(List.of(panel.request), AccessibilityCheck.all(panel).stream()
                    .filter(javax.swing.JTextArea.class::isInstance).toList());
            panel.failed("<html><b>Literal message</b>");
            yes(!showsHtml(panel), "a status label interprets markup");
        }));
        test("plain labels wrap long values and retain separate lines", () -> {
            String hash = "0123456789abcdef".repeat(4);
            LabelLines labels = edt(() -> new LabelLines("Explanation"));
            edt(() -> {
                labels.setSize(100, 300);
                labels.setText("Body\n" + hash);
                yes(labels.getComponentCount() > 2, "long value did not wrap");
                StringBuilder value = new StringBuilder();
                for (Component c : labels.getComponents()) {
                    yes(c instanceof JLabel && c.getPreferredSize().width <= 100, "line clipped");
                    value.append(((JLabel) c).getText());
                }
                eq("Body" + hash, value.toString());
                labels.setSize(1200, 300);
            });
            edt(() -> {
                eq(2, labels.getComponentCount());
                eq(hash, ((JLabel) labels.getComponent(1)).getText());
                labels.setText("");
                eq(0, labels.getComponentCount());
            });
        });
        test("Burp gets back the same request object and no change is ever reported", () -> {
            Fixture x = new Fixture(); HttpRequestResponse m = x.burp.message(Samples.request(STRIPE, Samples.body(STRIPE), now())); x.show(m); x.secret(Samples.secret(STRIPE));
            yes(x.editor.getRequest() == m.request() && !x.editor.isModified() && x.editor.selectedData() == null, "changed"); yes(!edt(() -> x.p().request.isEditable()), "editable"); x.unload();
        });
        test("shown only for requests with a supported header, in any letter case", () -> {
            Fixture x = new Fixture();
            yes(!x.editor.isEnabledFor(null) && !x.editor.isEnabledFor(x.burp.message("GET / HTTP/1.1\r\nHost: x\r\n\r\n".getBytes())), "shown");
            yes(x.editor.isEnabledFor(x.burp.message("POST / HTTP/2\r\nx-hub-signature-256: x\r\n\r\n".getBytes())), "hidden"); x.unload();
        });
        test("HTML, control and direction-changing characters are shown as text", () -> {
            Fixture x = new Fixture(); byte[] body = "<html><b>x</b>\u202e\u0007\r\n\u200f".getBytes(UTF_8);
            x.show(Samples.request(GITHUB, body, 0)); x.secret(Samples.secret(GITHUB)); String t = edt(() -> x.p().request.getText());
            yes(t.contains("<html><b>x</b>⟨202E⟩⟨07⟩⟨CR⟩\n⟨200F⟩"), t); yes(!showsHtml(x.p()), "a label renders HTML");
            x.show(("POST / HTTP/1.1\r\nwebhook-id: <html><img src=x>\r\nwebhook-timestamp: 1\r\nwebhook-signature: <html>\r\n\r\n").getBytes()); yes(!showsHtml(x.p()), "a label renders HTML"); x.unload();
        });
        test("incomplete request gives a clear message", () -> {
            byte[] raw = "POST / HTTP/1.1\r\nX-Hub-Signature-256: x".getBytes(); Analysis r = Analysis.of(GITHUB, raw, new byte[0], null, 0);
            yes(r.problem().contains("header block"), r.problem());
        });

        System.out.println("Secrets");
        test("secret is shared by tabs of the same format only, and can be cleared", () -> {
            Fixture x = new Fixture(); byte[] raw = Samples.request(STRIPE, Samples.body(STRIPE), now()); x.show(raw); x.secret(Samples.secret(STRIPE));
            SignatureEditor two = x.open(); edt(() -> two.setRequestResponse(x.burp.message(raw))); settle(two); eq("Valid", edt(() -> two.panel().signature.headline()));
            x.show(Samples.request(GITHUB, Samples.body(GITHUB), 0)); yes(x.line(x.p().signature).startsWith("Not checked"), "used for another format");
            x.show(raw); edt(() -> x.p().clear.doClick()); settle(x.editor); yes(x.line(x.p().signature).startsWith("Not checked"), "not cleared"); x.unload();
        });
        test("typed secret is wiped from the field, and very long input is refused", () -> {
            SecretField f = edt(SecretField::new); edt(() -> f.setText("canary")); var old = f.getDocument(); char[] c = edt(f::take);
            eq("canary", new String(c)); eq(0, f.getDocument().getLength()); eq("\0".repeat(6), old.getText(0, 6));
            edt(() -> f.setText("x".repeat(SecretField.LIMIT + 1))); eq(0, f.getDocument().getLength());
        });
        test("invalid Unicode in the secret gives a message and is not stored", () -> {
            Fixture x = new Fixture(); x.show(Samples.request(GITHUB, "{}".getBytes(), 0)); x.secret("a\ud83d"); yes(x.line(x.p().signature).contains("not valid Unicode"), x.line(x.p().signature)); x.unload();
        });
        test("background errors are logged, shown, and contain no secret or request data", () -> {
            Fixture x = new Fixture(); x.show(Samples.request(GITHUB, "{}".getBytes(), 0)); x.secret("canary-secret");
            HttpRequestResponse good = x.burp.message("POST /canary HTTP/1.1\r\nX-Hub-Signature-256: canary\r\n\r\ncanary".getBytes());
            HttpRequestResponse bad = x.burp.fake(HttpRequestResponse.class, (m, q) -> x.burp.fake(burp.api.montoya.http.message.requests.HttpRequest.class, (n, r) -> {
                if (n.getName().equals("headers")) return good.request().headers(); throw new IllegalStateException("synthetic failure"); }));
            x.show(bad); yes(x.line(x.p().signature).contains("Errors tab"), x.line(x.p().signature)); eq(1, x.burp.errors.size());
            yes(x.burp.errors.get(0).contains("synthetic failure") && !x.burp.errors.get(0).contains("canary"), x.burp.errors.get(0)); x.unload();
        });

        System.out.println("Responsiveness");
        test("only the newest of 300 quickly selected requests is shown", () -> {
            Fixture x = new Fixture(); x.show(Samples.request(GITHUB, "{}".getBytes(), 0)); x.secret(Samples.secret(GITHUB));
            edt(() -> { for (int i = 0; i < 300; i++) x.editor.setRequestResponse(x.burp.message(Samples.request(GITHUB, ("{\"n\":" + i + "}").getBytes(), 0))); });
            settle(x.editor); Thread.sleep(100); yes(edt(() -> x.p().request.getText()).endsWith("{\"n\":299}"), "old result shown"); x.unload();
        });
        test("a slow older check cannot replace a newer result", () -> {
            Fixture x = new Fixture(); x.show(Samples.request(GITHUB, "{}".getBytes(), 0)); x.secret(Samples.secret(GITHUB));
            var started = new java.util.concurrent.CountDownLatch(1); var release = new java.util.concurrent.CountDownLatch(1); var finished = new java.util.concurrent.CountDownLatch(1);
            HttpRequestResponse real = x.burp.message(Samples.request(GITHUB, "{\"old\":1}".getBytes(), 0));
            HttpRequestResponse slow = x.burp.fake(HttpRequestResponse.class, (m, q) -> x.burp.fake(burp.api.montoya.http.message.requests.HttpRequest.class, (n, r) -> {
                if (n.getName().equals("toByteArray")) { started.countDown(); release.await(3, java.util.concurrent.TimeUnit.SECONDS); }
                if (n.getName().equals("body")) finished.countDown();
                return n.invoke(real.request(), r); }));
            edt(() -> x.editor.setRequestResponse(slow)); yes(started.await(5, java.util.concurrent.TimeUnit.SECONDS), "not started");
            x.show(Samples.request(GITHUB, "{\"new\":1}".getBytes(), 0)); release.countDown(); yes(finished.await(5, java.util.concurrent.TimeUnit.SECONDS), "not finished"); Thread.sleep(200); edt(() -> { });
            yes(edt(() -> x.p().request.getText()).endsWith("{\"new\":1}"), "the older result replaced the newer one"); eq(List.of(), x.burp.errors); x.unload();
        });
        test("the interface stays responsive while 15 MB requests are checked", () -> {
            Fixture x = new Fixture(); byte[] body = new byte[15 * 1024 * 1024]; Arrays.fill(body, (byte) 'x'); byte[] raw = Samples.request(GITHUB, body, 0); raw[raw.length - 1] = 'y';
            x.show(Samples.request(GITHUB, "{}".getBytes(), 0)); x.secret(Samples.secret(GITHUB));
            HttpRequestResponse m = x.burp.message(raw); AtomicLong worst = new AtomicLong(); boolean[] stop = new boolean[1];
            Thread probe = new Thread(() -> { while (!stop[0]) { long t = System.nanoTime(); try { SwingUtilities.invokeAndWait(() -> { }); Thread.sleep(2); } catch (Exception e) { return; } worst.accumulateAndGet((System.nanoTime() - t) / 1_000_000, Math::max); } });
            probe.start(); long start = System.nanoTime(); for (int i = 0; i < 3; i++) x.show(m); long total = (System.nanoTime() - start) / 1_000_000; stop[0] = true; probe.join();
            yes(x.line(x.p().signature).startsWith("Does not match"), "wrong result"); yes(worst.get() < 250, "interface blocked for " + worst.get() + " ms"); yes(total > worst.get(), "work ran on the interface thread"); x.unload();
        });
        test("a request above 16 MiB is refused without being copied", () -> {
            Fixture x = new Fixture(); byte[] raw = Samples.request(GITHUB, new byte[RequestBytes.MAX_BYTES], 0); x.show(raw); yes(x.line(x.p().signature).contains("16 MiB"), x.line(x.p().signature)); x.unload();
        });
        test("16 KB display limit is stated, and cuts between characters", () -> {
            byte[] raw = Samples.request(GITHUB, "ل".repeat(20_000).getBytes(UTF_8), 0); RequestText t = RequestText.of(raw, SignedMap.of(raw, GITHUB));
            yes(t.note().contains("first 16,384 of 40,000"), t.note()); yes(!t.text().contains("\ufffd") && t.text().endsWith("ل"), "broken character");
        });

        System.out.println("Unloading");
        test("tab removed, threads stopped, secrets and request text gone", () -> {
            Fixture x = new Fixture(); x.show(Samples.request(STRIPE, Samples.body(STRIPE), now())); x.secret(Samples.secret(STRIPE)); edt(() -> x.p().secret.setText("half-typed"));
            x.unload(); edt(() -> { }); yes(!x.burp.registered, "tab still registered"); eq(0, x.p().secret.getDocument().getLength()); eq("", x.p().request.getText()); eq(null, x.editor.getRequest());
            Thread.sleep(50); eq(0L, Thread.getAllStackTraces().keySet().stream().filter(t -> t.getName().startsWith(Worker.THREAD_NAME) && t.isAlive()).count());
            edt(() -> x.editor.setRequestResponse(x.burp.message(Samples.request(STRIPE, Samples.body(STRIPE), now())))); edt(() -> { }); eq("", x.p().request.getText()); eq(List.of(), x.burp.errors);
        });
        test("unloading during a large check, 20 times, leaves nothing behind", () -> {
            byte[] raw = Samples.request(GITHUB, new byte[8 * 1024 * 1024], 0); List<WeakReference<Object>> old = new ArrayList<>();
            for (int i = 0; i < 20; i++) { Fixture x = new Fixture(); edt(() -> x.editor.setRequestResponse(x.burp.message(raw))); if (i % 2 == 0) x.unload(); else edt(x::unload); edt(() -> { }); eq(List.of(), x.burp.errors); old.add(new WeakReference<>(x.editor)); }
            for (int i = 0; i < 50 && old.stream().anyMatch(r -> r.get() != null); i++) { System.gc(); Thread.sleep(20); }
            // Swing itself may keep the most recently used component alive.
            yes(old.stream().filter(r -> r.get() != null).count() <= 1, "tabs are still in memory");
        });
        test("closing a tab in Burp frees it while the extension stays loaded", () -> {
            Fixture x = new Fixture(); List<WeakReference<Object>> old = new ArrayList<>(); byte[] raw = Samples.request(GITHUB, "{}".getBytes(), 0);
            for (int i = 0; i < 20; i++) { SignatureEditor e = x.open(); edt(() -> e.setRequestResponse(x.burp.message(raw))); settle(e); old.add(new WeakReference<>(e)); }
            for (int i = 0; i < 50 && old.stream().anyMatch(r -> r.get() != null); i++) { System.gc(); Thread.sleep(20); }
            yes(old.stream().filter(r -> r.get() != null).count() <= 1, "tabs are still in memory"); x.unload();
        });

        System.out.println("Use of Burp");
        test("only name, tab, theme, font, logging, unload and message reading are used", () -> {
            Fixture x = new Fixture(); x.show(Samples.request(SLACK, Samples.body(SLACK), now())); x.secret(Samples.secret(SLACK)); x.unload(); edt(() -> { });
            Set<String> allowed = Set.of("MontoyaApi.extension", "MontoyaApi.logging", "MontoyaApi.userInterface", "Extension.setName", "Extension.registerUnloadingHandler", "Logging.logToOutput",
                    "UserInterface.registerHttpRequestEditorProvider", "UserInterface.applyThemeToComponent", "UserInterface.currentEditorFont", "Registration.deregister",
                    "HttpRequestResponse.request", "HttpRequest.headers", "HttpRequest.toByteArray", "HttpRequest.body", "HttpHeader.name", "ByteArray.length", "ByteArray.getBytes");
            TreeSet<String> extra = new TreeSet<>(x.burp.calls); extra.removeAll(allowed); eq(new TreeSet<>(), extra); eq("Webhook Signature Inspector", x.burp.name);
        });

        System.out.println("\n" + passed + " passed, " + failed + " failed");
        System.exit(failed == 0 ? 0 : 1);
    }
}
