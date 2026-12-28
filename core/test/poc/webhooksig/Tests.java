package poc.webhooksig;

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static java.nio.charset.StandardCharsets.UTF_8;
import static poc.webhooksig.Format.*;

import java.io.BufferedReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import poc.webhooksig.Report.Freshness;
import poc.webhooksig.Report.PayloadRule;
import poc.webhooksig.Report.Signature;

/** Plain test runner, so that no third-party test library is needed. */
public final class Tests {
    static int passed, failed;
    interface T { void run() throws Exception; }
    static void test(String name, T t) {
        try { t.run(); passed++; System.out.println("  ok    " + name); }
        catch (Throwable e) { failed++; System.out.println("  FAIL  " + name + " -> " + e); }
    }
    static void eq(Object want, Object got) { if (!Objects.equals(want, got)) throw new AssertionError("want " + want + " got " + got); }
    static void yes(boolean b, String m) { if (!b) throw new AssertionError(m); }

    static byte[] req(byte[] body, String... headers) {
        byte[] h = ("POST /hook HTTP/1.1\r\n" + String.join("\r\n", headers) + "\r\n\r\n").getBytes(ISO_8859_1);
        byte[] out = Arrays.copyOf(h, h.length + body.length);
        System.arraycopy(body, 0, out, h.length, body.length);
        return out;
    }
    static Report check(Format f, String secret, long now, byte[] body, String... headers) {
        try (Secret s = new Secret(secret.toCharArray())) {
            return Verifier.verify(RequestBytes.parse(req(body, headers)), f, s, now, 300);
        }
    }
    static byte[] hmac(byte[] key, byte[] m) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256"); mac.init(new SecretKeySpec(key, "HmacSHA256")); return mac.doFinal(m);
    }
    static String github(String secret, byte[] signedBody) throws Exception {
        return "X-Hub-Signature-256: sha256=" + HexFormat.of().formatHex(hmac(secret.getBytes(UTF_8), signedBody));
    }

    static void rule(byte[] body, PayloadRule want) throws Exception {
        Report r = check(SHOPIFY, "k", 0, body, "X-Shopify-Hmac-Sha256: " + Base64.getEncoder().encodeToString(hmac("k".getBytes(), body)));
        eq(Signature.VALID, r.signature()); eq(want, r.payloadRule());
        eq(want == PayloadRule.NOT_MET, r.observations().toString().contains("not a JSON object"));
    }

    static final String SLACK_BODY = "token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c";
    static final String SW_SECRET = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    static final String SW_SIG = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=";
    static final byte[] SW_BODY = "{\"test\": 2432232314}".getBytes(UTF_8);
    static final String[] SW = {"webhook-id: msg_p5jXN8AQM9LWM0D4loKWxJek", "webhook-timestamp: 1614265330", "webhook-signature: " + SW_SIG};

    public static void main(String[] a) throws Exception {
        System.out.println("Published examples");
        test("GitHub documentation example", () -> eq(Signature.VALID, check(GITHUB, "It's a Secret to Everybody", 0, "Hello, World!".getBytes(UTF_8),
                "X-Hub-Signature-256: sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17").signature()));
        test("Slack documentation example", () -> eq(Signature.VALID, check(SLACK, "8f742231b10e8888abcd99yyyzzz85a5", 1531420618, SLACK_BODY.getBytes(UTF_8),
                "X-Slack-Request-Timestamp: 1531420618", "X-Slack-Signature: v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503").signature()));
        test("Standard Webhooks library example", () -> eq(Signature.VALID, check(STANDARD_WEBHOOKS, SW_SECRET, 1614265330, SW_BODY, SW).signature()));

        System.out.println("Exact body bytes");
        test("every byte value, blank lines and NUL survive parsing", () -> {
            byte[] body = new byte[260]; for (int i = 0; i < 256; i++) body[i] = (byte) i;
            body[256] = 13; body[257] = 10; body[258] = 13; body[259] = 10;
            yes(Arrays.equals(body, RequestBytes.parse(req(body, "Host: x")).body()), "body changed");
        });
        test("returned body is a copy", () -> {
            RequestBytes r = RequestBytes.parse(req(new byte[] {1, 2}, "Host: x")); r.body()[0] = 9; eq((byte) 1, r.body()[0]);
        });
        test("transfer framing is refused, not guessed", () -> eq(Signature.NOT_CHECKED, check(GITHUB, "k", 0, "5\r\nhello\r\n0\r\n\r\n".getBytes(),
                "Transfer-Encoding: chunked", github("k", "hello".getBytes())).signature()));
        test("incomplete headers and oversized input are rejected", () -> {
            for (byte[] bad : new byte[][] {"POST / HTTP/1.1\r\nHost: x".getBytes(), new byte[RequestBytes.MAX_BYTES + 1]})
                try { RequestBytes.parse(bad); throw new AssertionError("accepted"); } catch (IllegalArgumentException ok) { }
        });

        System.out.println("Signature validity is separate from freshness");
        test("valid signature + old timestamp", () -> {
            Report r = check(STANDARD_WEBHOOKS, SW_SECRET, 1614265330 + 9999, SW_BODY, SW);
            eq(Signature.VALID, r.signature()); eq(Freshness.TOO_OLD, r.freshness()); eq(9999L, r.ageSeconds()); eq(true, r.timestampAuthenticated());
        });
        test("invalid signature + current timestamp is marked unauthenticated", () -> {
            Report r = check(STANDARD_WEBHOOKS, SW_SECRET, 1614265330, "{}".getBytes(), SW);
            eq(Signature.INVALID, r.signature()); eq(Freshness.WITHIN_TOLERANCE, r.freshness()); eq(false, r.timestampAuthenticated());
        });
        test("tolerance edges: 300 inside, 301 outside, both directions", () -> {
            long t = 1614265330;
            eq(Freshness.WITHIN_TOLERANCE, check(STANDARD_WEBHOOKS, SW_SECRET, t + 300, SW_BODY, SW).freshness());
            eq(Freshness.TOO_OLD, check(STANDARD_WEBHOOKS, SW_SECRET, t + 301, SW_BODY, SW).freshness());
            eq(Freshness.WITHIN_TOLERANCE, check(STANDARD_WEBHOOKS, SW_SECRET, t - 300, SW_BODY, SW).freshness());
            eq(Freshness.IN_FUTURE, check(STANDARD_WEBHOOKS, SW_SECRET, t - 301, SW_BODY, SW).freshness());
        });
        test("GitHub and Shopify report no signed timestamp", () -> {
            eq(Freshness.NO_SIGNED_TIMESTAMP, check(GITHUB, "k", 0, new byte[0], github("k", new byte[0])).freshness());
            Report s = check(SHOPIFY, "k", 0, "{}".getBytes(), "X-Shopify-Triggered-At: 2020-01-01T00:00:00Z",
                    "X-Shopify-Hmac-Sha256: " + Base64.getEncoder().encodeToString(hmac("k".getBytes(), "{}".getBytes())));
            eq(Signature.VALID, s.signature()); eq(Freshness.NO_SIGNED_TIMESTAMP, s.freshness()); eq(null, s.ageSeconds());
        });

        System.out.println("No unproven causes");
        test("wrong secret, changed body and changed header give the same neutral text", () -> {
            Report x = check(STANDARD_WEBHOOKS, "whsec_" + "A".repeat(32), 1614265330, SW_BODY, SW);
            Report y = check(STANDARD_WEBHOOKS, SW_SECRET, 1614265330, "{\"test\": 1}".getBytes(), SW);
            Report z = check(STANDARD_WEBHOOKS, SW_SECRET, 1614265330, SW_BODY, "webhook-id: other", SW[1], SW[2]);
            for (Report r : List.of(x, y, z)) { eq(Signature.INVALID, r.signature()); eq(Verifier.UNEXPLAINED, r.detail()); eq(List.of(), r.evidence()); }
        });
        record Case(String phrase, byte[] signed, byte[] received) {}
        for (Case c : List.of(
                new Case("final LF is removed", "{}".getBytes(), "{}\n".getBytes()),
                new Case("final CRLF is removed", "{}".getBytes(), "{}\r\n".getBytes()),
                new Case("one LF is added", "{}\n".getBytes(), "{}".getBytes()),
                new Case("one CRLF is added", "{}\r\n".getBytes(), "{}".getBytes()),
                new Case("CRLF line endings in the body become LF", "a\nb".getBytes(), "a\r\nb".getBytes()),
                new Case("LF line endings in the body become CRLF", "a\r\nb".getBytes(), "a\nb".getBytes()),
                new Case("byte order mark is removed", "{}".getBytes(), "\ufeff{}".getBytes(UTF_8))))
            test("proven: " + c.phrase, () -> {
                Report r = check(GITHUB, "k", 0, c.received, github("k", c.signed));
                eq(Signature.INVALID, r.signature()); eq(1, r.evidence().size()); yes(r.evidence().get(0).contains(c.phrase), r.evidence().toString());
            });
        test("proven: whitespace around the secret", () -> {
            Report r = check(GITHUB, " k\n", 0, "{}".getBytes(), github("k", "{}".getBytes()));
            eq(Signature.INVALID, r.signature()); yes(r.evidence().toString().contains("whitespace is removed from the secret"), r.evidence().toString());
        });
        test("Content-Length difference is an observation, not a cause", () -> {
            Report r = check(GITHUB, "k", 0, "{}".getBytes(), "Content-Length: 9", github("other", "{}".getBytes()));
            eq(Verifier.UNEXPLAINED, r.detail()); yes(r.observations().toString().contains("Content-Length says 9"), "missing"); eq(List.of(), r.evidence());
        });


        System.out.println("Shopify JSON-object rule");
        test("starting with '{' is not enough; signature stays VALID", () -> {
            for (String b : List.of("", "[]", "a=1", " {}", "{", "{]", "{\"a\":1,}", "{} x", "{\"a\":01}", "\ufeff{}")) rule(b.getBytes(UTF_8), PayloadRule.NOT_MET);
            for (String b : List.of("{}", "{}\n", "{\"a\":[1,{\"b\":null}]}")) rule(b.getBytes(UTF_8), PayloadRule.MET);
        });
        test("bytes that are not UTF-8 are not JSON", () -> {
            rule(new byte[] {'{', '"', (byte) 0xFF, '"', ':', '1', '}'}, PayloadRule.NOT_MET);
            rule(new byte[] {'{', '"', (byte) 0xC3, '"', ':', '1', '}'}, PayloadRule.NOT_MET);
            rule(new byte[] {'{', '"', (byte) 0xED, (byte) 0xA0, (byte) 0x80, '"', ':', '1', '}'}, PayloadRule.NOT_MET);
        });
        test("two million nested arrays do not overflow the stack", () -> {
            int n = 2_000_000; byte[] b = new byte[2 * n + 6];
            System.arraycopy("{\"a\":".getBytes(), 0, b, 0, 5); Arrays.fill(b, 5, 5 + n, (byte) '['); Arrays.fill(b, 5 + n, 5 + 2 * n, (byte) ']'); b[2 * n + 5] = '}';
            rule(b, PayloadRule.MET); b[5 + n] = '}'; rule(b, PayloadRule.NOT_MET);
        });
        test("other formats and unchecked signatures are NOT_EVALUATED", () -> {
            eq(PayloadRule.NOT_EVALUATED, check(GITHUB, "k", 0, "x".getBytes(), github("k", "x".getBytes())).payloadRule());
            eq(PayloadRule.NOT_EVALUATED, check(SHOPIFY, "k", 0, "{}".getBytes(), "Host: x").payloadRule());
        });
        shopifyJson(Path.of(a[0], "shopify-json.tsv"));

        System.out.println("Ambiguous or unsupported input is never a pass");
        String ok = github("k", "{}".getBytes());
        test("missing, repeated and malformed headers", () -> {
            eq(Signature.NOT_CHECKED, check(GITHUB, "k", 0, "{}".getBytes(), "Host: x").signature());
            eq(Signature.NOT_CHECKED, check(GITHUB, "k", 0, "{}".getBytes(), ok, ok).signature());
            eq(Signature.NOT_CHECKED, check(GITHUB, "k", 0, "{}".getBytes(), ok.toUpperCase().replace("SHA256=", "sha256=")).signature());
        });
        test("non-canonical Base64 spelling of a correct signature is refused", () -> {
            char last = SW_SIG.charAt(SW_SIG.length() - 2); String abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            String alt = SW_SIG.substring(0, SW_SIG.length() - 2) + abc.charAt(abc.indexOf(last) + 1) + "=";
            yes(Arrays.equals(Base64.getDecoder().decode(SW_SIG.substring(3)), Base64.getDecoder().decode(alt.substring(3))), "test is wrong");
            yes(check(STANDARD_WEBHOOKS, SW_SECRET, 1614265330, SW_BODY, SW[0], SW[1], "webhook-signature: " + alt).signature() != Signature.VALID, "accepted");
        });
        test("empty secret", () -> eq(Signature.NOT_CHECKED, check(GITHUB, "", 0, "{}".getBytes(), ok).signature()));
        test("Stripe: two t entries, v0 only, no t", () -> {
            String v = "v1=" + "a".repeat(64);
            for (String h : List.of("t=1,t=2," + v, "t=1,v0=" + "a".repeat(64), v, "t=01," + v, "")) eq(Signature.NOT_CHECKED, check(STRIPE, "k", 0, new byte[0], "Stripe-Signature: " + h).signature());
        });
        test("Stripe: debug entries accepted, hash suffix only called a hint", () -> {
            byte[] b = "{}".getBytes(); String suffix = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b)).substring(56);
            String sig = HexFormat.of().formatHex(hmac("whsec_x".getBytes(), "5.{}".getBytes()));
            Report r = check(STRIPE, "whsec_x", 5, b, "Stripe-Signature: t=5,v1=" + sig + ",secret=whsec_***x,destination=we_1,payload=" + suffix);
            eq(Signature.VALID, r.signature()); yes(r.observations().toString().contains("only a hint"), "missing");
        });
        test("Standard Webhooks: asymmetric only is unsupported; mixed checks v1", () -> {
            eq(Signature.NOT_CHECKED, check(STANDARD_WEBHOOKS, SW_SECRET, 0, SW_BODY, SW[0], SW[1], "webhook-signature: v1a,abc=").signature());
            Report r = check(STANDARD_WEBHOOKS, SW_SECRET, 0, SW_BODY, SW[0], SW[1], "webhook-signature: v2a,abc= " + SW_SIG);
            eq(Signature.VALID, r.signature()); yes(r.observations().toString().contains("was not checked"), "missing");
        });

        System.out.println("Secrets");
        test("caller's array is wiped, toString hides it, closed secret is unusable", () -> {
            char[] c = "canary-secret".toCharArray(); Secret s = new Secret(c);
            eq("\0".repeat(13), new String(c)); yes(!s.toString().contains("canary"), "leaked"); s.close();
            var f = Secret.class.getDeclaredField("utf8"); f.setAccessible(true);
            for (byte b : (byte[]) f.get(s)) eq((byte) 0, b);
            try { s.copy(); throw new AssertionError("usable"); } catch (IllegalStateException good) { }
        });
        test("no report repeats the secret, headers or body, on any path", () -> {
            for (Format f : Format.values()) for (String k : List.of("canary-secret!", "whsec_canary-secret!", " canary-secret ", "whsec_Y2FuYXJ5"))
                for (String[] h : new String[][] {
                        {SW[0].replace("msg_", "canary"), SW[1], SW[2], ok, "X-Shopify-Hmac-Sha256: " + SW_SIG.substring(3), "X-Slack-Request-Timestamp: 5", "X-Slack-Signature: v0=" + "a".repeat(64), "Stripe-Signature: t=5,v1=" + "a".repeat(64) + ",canary=1", "Content-Encoding: canary"},
                        {"webhook-id: canary", "webhook-timestamp: canary", "webhook-signature: v1,canary", "X-Hub-Signature-256: canary", "X-Shopify-Hmac-Sha256: canary", "X-Slack-Request-Timestamp: canary", "X-Slack-Signature: canary", "Stripe-Signature: t=canary,v1=canary", "Content-Length: canary"},
                        {"Transfer-Encoding: canary"}}) {
                    String r = check(f, k, 1614265330, "canary-body".getBytes(), h).toString();
                    yes(!r.contains("canary") && !r.contains("Y2FuYXJ5"), "leaked in " + f + ": " + r);
                }
        });
        test("parse and argument errors do not repeat input", () -> {
            for (String bad : List.of("canary", "POST / HTTP/1.1\r\ncanary\r\n\r\n", "POST / HTTP/1.1\r\nA: b\r\n canary: x\r\n\r\n"))
                try { RequestBytes.parse(bad.getBytes()); throw new AssertionError("accepted"); }
                catch (IllegalArgumentException e) { yes(!e.toString().contains("canary") && e.getCause() == null, e.toString()); }
        });
        test("invalid Unicode is refused, not silently altered, and is still wiped", () -> {
            char[] c = {'k', '\ud83d', 'x'};
            try { new Secret(c); throw new AssertionError("accepted"); } catch (IllegalArgumentException e) { yes(e.getCause() == null, "cause kept"); }
            eq("\0\0\0", new String(c));
        });
        test("non-English secret works", () -> {
            String k = "\u0633\u0631\u0651-\ud83d\udd11"; eq(Signature.VALID, check(GITHUB, k, 0, "{}".getBytes(), github(k, "{}".getBytes())).signature());
        });
        test("key object: wiped on close, hidden, refuses serialisation", () -> {
            byte[] raw = "canary".getBytes(); HmacKey k = new HmacKey(raw); yes(!k.toString().contains("canary"), "leaked");
            try { new java.io.ObjectOutputStream(new java.io.ByteArrayOutputStream()).writeObject(k); throw new AssertionError("serialised"); } catch (java.io.NotSerializableException good) { }
            k.close(); yes(Arrays.equals(new byte[6], raw), "not wiped"); eq(null, k.getEncoded()); eq(true, k.isDestroyed());
        });
        test("caller mistakes: closed secret, bad time or tolerance", () -> {
            RequestBytes q = RequestBytes.parse(req("{}".getBytes(), ok)); Secret s = new Secret("k".toCharArray());
            for (long[] v : new long[][] {{-1, 300}, {0, -1}, {Long.MAX_VALUE, 300}, {0, Long.MAX_VALUE}})
                try { Verifier.verify(q, GITHUB, s, v[0], v[1]); throw new AssertionError("accepted"); } catch (IllegalArgumentException good) { }
            s.close(); try { Verifier.verify(q, GITHUB, s, 0, 300); throw new AssertionError("usable"); } catch (IllegalStateException good) { }
        });

        System.out.println("Comparison with reference verdicts");
        differential(Path.of(a[0], "differential.tsv"));
        fuzz();
        System.out.println("\n" + passed + " passed, " + failed + " failed");
        System.exit(failed == 0 ? 0 : 1);
    }

    static void shopifyJson(Path file) throws Exception {
        int n = 0, wrong = 0, trap = 0;
        for (String l : Files.readAllLines(file)) {
            String[] c = l.split("\t"); byte[] body = Base64.getDecoder().decode(c[1]); boolean want = c[0].equals("true"); n++;
            if (JsonObjectCheck.isObject(body) != want) { wrong++; if (wrong < 5) System.out.println("        " + want + " " + new String(body, UTF_8)); }
            if (!want && body[0] == '{') trap++;
        }
        int w = wrong;
        test(n + " bodies judged by Shopify's library (" + trap + " start with '{' but are rejected), " + w + " disagreements", () -> eq(0, w));
    }

    static void differential(Path file) throws Exception {
        TreeMap<String, int[]> n = new TreeMap<>(); // cases, library signature, library acceptance, wrong signature, wrong acceptance
        int falseCause = 0; List<String> bad = new ArrayList<>();
        try (BufferedReader in = Files.newBufferedReader(file)) {
            for (String l; (l = in.readLine()) != null; ) {
                String[] c = l.split("\t"); Format f = Format.valueOf(c[1]); long now = Long.parseLong(c[3]);
                Report r;
                try (Secret s = new Secret(new String(Base64.getDecoder().decode(c[8]), UTF_8).toCharArray())) {
                    r = Verifier.verify(RequestBytes.parse(Base64.getDecoder().decode(c[9])), f, s, now, 300);
                }
                boolean sig = r.signature() == Signature.VALID;
                // Stripe's library does not reject future times; Shopify's also applies its body rule.
                boolean accepted = sig && r.freshness() != Freshness.TOO_OLD && (f == STRIPE || r.freshness() != Freshness.IN_FUTURE)
                        && r.payloadRule() != PayloadRule.NOT_MET;
                int[] x = n.computeIfAbsent(c[1], k -> new int[5]); x[0]++;
                if (c[5].equals("library")) x[1]++;
                if (c[7].equals("library")) x[2]++;
                boolean w1 = sig != Boolean.parseBoolean(c[4]), w2 = accepted != Boolean.parseBoolean(c[6]);
                if (w1) x[3]++;
                if (w2) x[4]++;
                if ((w1 || w2) && bad.size() < 5) bad.add("        case " + c[0] + " " + c[1] + " " + c[2] + " " + r.signature() + " " + r.freshness() + " " + r.payloadRule());
                // Evidence is only allowed for a change that was really made.
                if (!r.evidence().isEmpty() && !c[2].equals("body-newline-added") && !c[2].equals("body-truncated")) falseCause++;
            }
        }
        int wrong = falseCause;
        for (var e : n.entrySet()) {
            int[] x = e.getValue();
            test(String.format("%-17s %4d cases: signature (%4d by library) %d wrong, acceptance (%4d by library) %d wrong", e.getKey(), x[0], x[1], x[3], x[2], x[4]), () -> eq(0, x[3] + x[4]));
        }
        test("no cause claimed for wrong secrets or altered signatures, bytes, times or IDs", () -> eq(0, wrong));
        bad.forEach(System.out::println);
    }

    /** Random junk must never crash the verifier with an unexpected exception or verify. */
    static void fuzz() {
        test("100,000 random malformed requests: no crash, no false VALID", () -> {
            Random r = new Random(7); String abc = "tv10=,. ;:azAF+/\t"; String[] names = {"Stripe-Signature", "X-Hub-Signature-256", "X-Slack-Signature", "X-Slack-Request-Timestamp", "X-Shopify-Hmac-Sha256", "webhook-id", "webhook-timestamp", "webhook-signature", "Content-Length"};
            for (int i = 0; i < 100_000; i++) {
                List<String> h = new ArrayList<>(List.of("Host: x"));
                for (int j = r.nextInt(6); j > 0; j--) {
                    StringBuilder v = new StringBuilder(); for (int k = r.nextInt(80); k > 0; k--) v.append(abc.charAt(r.nextInt(abc.length())));
                    h.add(names[r.nextInt(names.length)] + ": " + v);
                }
                byte[] body = new byte[r.nextInt(20)]; r.nextBytes(body);
                yes(check(Format.values()[i % 5], "whsec_AAAA", 0, body, h.toArray(String[]::new)).signature() != Signature.VALID, "false VALID");
            }
        });
    }
}
