package poc.webhooksig.kit;

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Random;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Test tool, separate from the extension. Sends synthetic webhooks through Burp's proxy to a
 * receiver in this same program, and compares every body byte. It uses only 127.0.0.1.
 *
 * Usage: java -jar compatibility-kit.jar proxy [port]     (default 8080)
 *        java -jar compatibility-kit.jar files FOLDER
 */
public final class CompatibilityKit {
    record Sample(String id, String what, String format, String secret, String path, String headers, byte[] body, String expected) {}

    static final byte[] JSON = "{\"id\":\"evt_synthetic\",\"amount\":1200,\"name\":\"\u0645\u0631\u062d\u0628\u0627\"}".getBytes(UTF_8);

    public static void main(String[] a) throws Exception {
        if (a.length >= 1 && a[0].equals("proxy") && a.length <= 2) System.exit(proxy(a.length == 2 ? Integer.parseInt(a[1]) : 8080) ? 0 : 1);
        else if (a.length == 2 && a[0].equals("files")) files(Path.of(a[1]));
        else { System.out.println("Usage: proxy [port]  |  files FOLDER"); System.exit(2); }
    }

    static List<Sample> samples(long now) {
        List<Sample> s = new ArrayList<>();
        String std = "whsec_" + Base64.getEncoder().encodeToString("synthetic-standard-webhooks-key!".getBytes(UTF_8));
        s.add(sample("S1", "Stripe, JSON", "Stripe", "whsec_synthetic_stripe", now, JSON, "Valid / Recent / No rule"));
        s.add(sample("S2", "GitHub, JSON", "GitHub", "synthetic-github", now, JSON, "Valid / Unknown / No rule"));
        s.add(sample("S3", "Slack, form data", "Slack", "synthetic-slack", now, "token=x&text=a+b%20c".getBytes(UTF_8), "Valid / Recent / No rule"));
        s.add(sample("S4", "Shopify, JSON object", "Shopify", "synthetic-shopify", now, JSON, "Valid / Unknown / Meets Shopify's rule"));
        s.add(sample("S5", "Standard Webhooks, JSON", "Standard Webhooks", std, now, JSON, "Valid / Recent / No rule"));
        s.add(sample("S6", "Slack, two hours old", "Slack", "synthetic-slack", now - 7200, JSON, "Valid / Too old / No rule"));
        s.add(sample("S7", "Shopify, JSON array", "Shopify", "synthetic-shopify", now, "[1,2]".getBytes(UTF_8), "Valid / Unknown / Breaks Shopify's rule"));
        Sample v = sample("S8", "GitHub, final newline added after signing", "GitHub", "synthetic-github", now, JSON, "Does not match / Unknown / No rule; evidence: final LF");
        byte[] longer = Arrays.copyOf(JSON, JSON.length + 1);
        longer[JSON.length] = '\n';
        s.add(new Sample(v.id, v.what, v.format, v.secret, v.path, v.headers, longer, v.expected));
        byte[] all = new byte[256], big = new byte[1 << 20];
        for (int i = 0; i < 256; i++) all[i] = (byte) i;
        new Random(5).nextBytes(big);
        String ok = "Valid / Unknown / No rule";
        s.add(sample("B1", "every byte value", "GitHub", "synthetic-github", now, all, ok));
        s.add(sample("B2", "mixed line endings and blank lines", "GitHub", "synthetic-github", now, "a\r\n\r\nb\nc\rd\r\n".getBytes(UTF_8), ok));
        s.add(sample("B3", "byte order mark", "GitHub", "synthetic-github", now, "\ufeff{}".getBytes(UTF_8), ok));
        s.add(sample("B4", "empty body", "GitHub", "synthetic-github", now, new byte[0], ok));
        s.add(sample("B5", "spaces at both ends", "GitHub", "synthetic-github", now, "  {} \t ".getBytes(UTF_8), ok));
        s.add(sample("B6", "1 MB of random bytes", "GitHub", "synthetic-github", now, big, ok));
        return s;
    }

    static Sample sample(String id, String what, String format, String secret, long t, byte[] body, String expected) {
        byte[] key = secret.getBytes(UTF_8);
        HexFormat hex = HexFormat.of();
        String h = switch (format) {
            case "Stripe" -> "Stripe-Signature: t=" + t + ",v1=" + hex.formatHex(mac(key, t + ".", body));
            case "GitHub" -> "X-GitHub-Event: ping\r\nX-Hub-Signature-256: sha256=" + hex.formatHex(mac(key, "", body));
            case "Slack" -> "X-Slack-Request-Timestamp: " + t + "\r\nX-Slack-Signature: v0=" + hex.formatHex(mac(key, "v0:" + t + ":", body));
            case "Shopify" -> "X-Shopify-Topic: orders/create\r\nX-Shopify-Hmac-Sha256: " + Base64.getEncoder().encodeToString(mac(key, "", body));
            default -> "webhook-id: msg_synthetic\r\nwebhook-timestamp: " + t + "\r\nwebhook-signature: v1,"
                    + Base64.getEncoder().encodeToString(mac(Base64.getDecoder().decode(secret.substring(6)), "msg_synthetic." + t + ".", body));
        };
        return new Sample(id, what, format, secret, "/" + id + "-" + format.replace(' ', '-').toLowerCase(Locale.ROOT), h, body, expected);
    }

    static byte[] mac(byte[] key, String prefix, byte[] body) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            m.update(prefix.getBytes(UTF_8));
            return m.doFinal(body);
        } catch (GeneralSecurityException e) { throw new IllegalStateException(e); }
    }

    static String sha(byte[] b) throws GeneralSecurityException { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b)); }

    static byte[] request(Sample s, String target, String host) {
        byte[] head = ("POST " + target + " HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/octet-stream\r\nContent-Length: " + s.body.length
                + "\r\n" + s.headers + "\r\nConnection: close\r\n\r\n").getBytes(ISO_8859_1);
        byte[] out = Arrays.copyOf(head, head.length + s.body.length);
        System.arraycopy(s.body, 0, out, head.length, s.body.length);
        return out;
    }

    static void files(Path folder) throws Exception {
        Files.createDirectories(folder);
        StringBuilder t = new StringBuilder("Synthetic test requests. The expected order is Signature / Freshness / Payload.\r\n\r\n");
        for (Sample s : samples(System.currentTimeMillis() / 1000)) {
            String name = s.id + ".http";
            Files.write(folder.resolve(name), request(s, s.path, "receiver.invalid"));
            t.append(describe(s)).append("\r\n");
        }
        Files.writeString(folder.resolve("EXPECTED.txt"), t);
        System.out.println("Written to " + folder.toAbsolutePath());
    }

    static String describe(Sample s) throws GeneralSecurityException {
        return String.format(Locale.ENGLISH, "%s  %s%n    secret:   %s%n    expected: %s%n    body:     %,d bytes, SHA-256 %s%n", s.id, s.what, s.secret, s.expected, s.body.length, sha(s.body));
    }

    static boolean proxy(int port) throws Exception {
        InetAddress local = InetAddress.getByAddress(new byte[] {127, 0, 0, 1});
        int same = 0, total = 0;
        try (ServerSocket receiver = new ServerSocket(0, 5, local)) {
            receiver.setSoTimeout(15_000);
            String host = "127.0.0.1:" + receiver.getLocalPort();
            System.out.println("Sending synthetic webhooks through 127.0.0.1:" + port + ". Turn Intercept off in Burp.\n");
            for (Sample s : samples(System.currentTimeMillis() / 1000)) {
                total++;
                String result;
                try (Socket c = new Socket()) {
                    c.connect(new InetSocketAddress(local, port), 5_000);
                    c.setSoTimeout(15_000);
                    byte[] out = request(s, "http://" + host + s.path, host);
                    Thread writer = new Thread(() -> { try { c.getOutputStream().write(out); c.getOutputStream().flush(); } catch (IOException e) { /* the comparison below reports it */ } });
                    writer.setDaemon(true);
                    writer.start();
                    byte[] got;
                    try (Socket r = receiver.accept()) {
                        r.setSoTimeout(15_000);
                        got = readBody(r.getInputStream());
                        r.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".getBytes(ISO_8859_1));
                        r.getOutputStream().flush();
                    }
                    c.getInputStream().readAllBytes();
                    boolean equal = Arrays.equals(s.body, got);
                    if (equal) same++;
                    result = equal ? "SAME BYTES" : "DIFFERENT: sent " + s.body.length + ", received " + got.length + " bytes";
                } catch (IOException e) {
                    result = "FAILED: " + e.getMessage();
                }
                System.out.println("[" + result + "]\n" + describe(s));
            }
        }
        System.out.println(same + " of " + total + " bodies arrived unchanged.");
        return same == total;
    }

    static byte[] readBody(InputStream in) throws IOException {
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int end = 0;
        while (end != 0x0D0A0D0A) {
            int c = in.read();
            if (c < 0 || head.size() > 100_000) throw new IOException("incomplete headers received");
            head.write(c);
            end = end << 8 | c;
        }
        for (String l : head.toString(ISO_8859_1).split("\r\n")) {
            String x = l.toLowerCase(Locale.ROOT);
            if (x.startsWith("content-length:")) return in.readNBytes(Integer.parseInt(x.substring(15).trim()));
            if (x.startsWith("transfer-encoding:")) throw new IOException("the body was re-framed with " + l);
        }
        return new byte[0];
    }
}
