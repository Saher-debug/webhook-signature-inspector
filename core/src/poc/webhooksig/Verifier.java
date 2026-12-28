package poc.webhooksig;

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.ByteArrayOutputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import poc.webhooksig.Report.Freshness;
import poc.webhooksig.Report.PayloadRule;
import poc.webhooksig.Report.Signature;

/** Offline verification. Does no I/O; the caller supplies the request, the secret and the time. */
public final class Verifier {
    public static final long DEFAULT_TOLERANCE_SECONDS = 300;

    static final String UNEXPLAINED =
            "The computed signature does not match. A wrong secret, a changed body and a changed signed "
            + "header all look the same here, so the cause is not known.";

    private static final Pattern HEX = Pattern.compile("[0-9a-f]{64}");
    private static final Pattern B64 = Pattern.compile("[A-Za-z0-9+/]{43}=");
    private static final Pattern UNIX = Pattern.compile("0|[1-9][0-9]{0,11}");
    private static final byte[] NONE = new byte[0];
    private static final long MAX_TIME = 999_999_999_999L; // same 12 digits as UNIX

    /** What one format needs: received signatures, bytes signed before the body, timestamp. */
    private record Parsed(List<byte[]> candidates, byte[] prefix, String timestamp,
                          PayloadRule payloadRule, List<String> parts, List<String> observations) {}

    @SuppressWarnings("serial")
    private static final class Unchecked extends Exception {
        Unchecked(String m) { super(m, null, false, false); }
    }

    private Verifier() {}

    /**
     * @param nowUnix   current time in Unix seconds, supplied by the caller
     * @param tolerance allowed age, and allowed lead, in seconds
     */
    public static Report verify(RequestBytes req, Format format, Secret secret, long nowUnix, long tolerance) {
        if (nowUnix < 0 || nowUnix > MAX_TIME || tolerance < 0 || tolerance > MAX_TIME)
            throw new IllegalArgumentException("The time or tolerance is out of range.");
        List<String> parts = List.of(), obs = new ArrayList<>();
        try {
            if (secret.isEmpty()) throw new Unchecked("No secret was given.");
            for (String te : req.values("Transfer-Encoding"))
                if (!te.equalsIgnoreCase("identity"))
                    throw new Unchecked("The body still has transfer framing, so its original bytes are not known.");
            Parsed p = parse(req, format);
            parts = p.parts;
            obs.addAll(p.observations);
            byte[] body = req.bodyInternal();
            addLengthObservation(req, body, obs);
            try (HmacKey key = key(format, secret, obs)) {
                boolean ok = matches(p, key, body);
                List<String> evidence = ok ? List.of() : probe(p, format, key, secret, body);
                String detail = ok ? "The signature matches these exact body bytes and this secret."
                        : evidence.isEmpty() ? UNEXPLAINED
                        : "The computed signature does not match the request as received. See evidence.";
                boolean covered = p.timestamp != null;
                return new Report(format, ok ? Signature.VALID : Signature.INVALID, detail,
                        covered ? freshness(p.timestamp, nowUnix, tolerance) : Freshness.NO_SIGNED_TIMESTAMP,
                        covered ? age(p.timestamp, nowUnix) : null, ok && covered, p.payloadRule,
                        parts, List.copyOf(obs), evidence);
            }
        } catch (Unchecked e) {
            return new Report(format, Signature.NOT_CHECKED, e.getMessage(), headerFreshness(req, format, nowUnix, tolerance),
                    age(rawTimestamp(req, format), nowUnix), false, PayloadRule.NOT_EVALUATED,
                    parts, List.copyOf(obs), List.of());
        }
    }

    // ---- formats -------------------------------------------------------------------------------

    private static Parsed parse(RequestBytes req, Format format) throws Unchecked {
        return switch (format) {
            case STRIPE -> stripe(req);
            case GITHUB -> {
                String v = one(req, "X-Hub-Signature-256");
                if (!v.startsWith("sha256=") || !HEX.matcher(v.substring(7)).matches())
                    throw new Unchecked("X-Hub-Signature-256 is not 'sha256=' and 64 lowercase hex digits.");
                yield new Parsed(List.of(hex(v.substring(7))), NONE, null, PayloadRule.NOT_EVALUATED, List.of("raw body"),
                        List.of("GitHub signs only the body. Its headers, including the event name and delivery ID, are not signed."));
            }
            case SLACK -> {
                String v = one(req, "X-Slack-Signature");
                String ts = unix(one(req, "X-Slack-Request-Timestamp"));
                if (!v.startsWith("v0=") || !HEX.matcher(v.substring(3)).matches())
                    throw new Unchecked("X-Slack-Signature is not 'v0=' and 64 lowercase hex digits.");
                yield new Parsed(List.of(hex(v.substring(3))), ("v0:" + ts + ":").getBytes(UTF_8), ts, PayloadRule.NOT_EVALUATED,
                        List.of("'v0:'", "X-Slack-Request-Timestamp", "':'", "raw body"), List.of());
            }
            case SHOPIFY -> {
                String v = one(req, "X-Shopify-Hmac-Sha256");
                byte[] mac = base64(v);
                if (mac == null) throw new Unchecked("X-Shopify-Hmac-Sha256 is not the Base64 form of 32 bytes.");
                List<String> obs = new ArrayList<>(List.of(
                        "Shopify signs only the body. Its headers, including topic, shop domain and any time, are not signed."));
                boolean object = JsonObjectCheck.isObject(req.bodyInternal());
                if (!object)
                    obs.add("The body is not a JSON object that starts with '{'. Shopify tells receivers to reject such a body even when its signature is valid.");
                yield new Parsed(List.of(mac), NONE, null, object ? PayloadRule.MET : PayloadRule.NOT_MET, List.of("raw body"), obs);
            }
            case STANDARD_WEBHOOKS -> standard(req);
        };
    }

    private static Parsed stripe(RequestBytes req) throws Unchecked {
        List<byte[]> v1 = new ArrayList<>();
        List<String> obs = new ArrayList<>();
        String ts = null, debugPayload = null;
        boolean anyV1 = false;
        for (String item : one(req, "Stripe-Signature").split(",")) {
            int eq = item.indexOf('=');
            if (eq < 0) continue;
            String k = item.substring(0, eq), v = item.substring(eq + 1);
            switch (k) {
                case "t" -> {
                    if (ts != null) throw new Unchecked("Stripe-Signature has more than one t entry.");
                    ts = v;
                }
                case "v1" -> { anyV1 = true; if (HEX.matcher(v).matches()) v1.add(hex(v)); }
                case "payload" -> debugPayload = v;
                default -> { }
            }
        }
        if (ts == null) throw new Unchecked("Stripe-Signature has no t entry.");
        if (v1.isEmpty()) throw new Unchecked(anyV1 ? "No v1 entry is 64 lowercase hex digits." : "Stripe-Signature has no v1 entry.");
        unix(ts);
        if (debugPayload != null && debugPayload.matches("[0-9a-f]{8,64}")) {
            boolean same = HexFormat.of().formatHex(sha256(req.bodyInternal())).endsWith(debugPayload);
            obs.add("Stripe's unsigned debug value " + (same ? "matches" : "does not match")
                    + " this body's SHA-256. It is only a hint, because anyone can forge it.");
        }
        return new Parsed(v1, (ts + ".").getBytes(UTF_8), ts, PayloadRule.NOT_EVALUATED, List.of("t value", "'.'", "raw body"), obs);
    }

    private static Parsed standard(RequestBytes req) throws Unchecked {
        String id = one(req, "webhook-id"), ts = unix(one(req, "webhook-timestamp"));
        String sig = one(req, "webhook-signature");
        if (id.isEmpty()) throw new Unchecked("webhook-id is empty.");
        List<byte[]> v1 = new ArrayList<>();
        List<String> obs = new ArrayList<>();
        boolean other = false;
        for (String s : sig.split(" ")) {
            byte[] mac = s.startsWith("v1,") ? base64(s.substring(3)) : null;
            if (mac != null) v1.add(mac);
            else if (s.startsWith("v1a,") || s.startsWith("v2a,")) other = true;
        }
        if (other) obs.add("An asymmetric (public-key) signature is also present. It was not checked.");
        if (v1.isEmpty()) throw new Unchecked(other
                ? "Only an asymmetric (public-key) signature is present, which is not supported."
                : "webhook-signature has no well-formed v1 entry.");
        ByteArrayOutputStream prefix = new ByteArrayOutputStream();
        prefix.writeBytes(id.getBytes(ISO_8859_1)); // header bytes as received
        prefix.writeBytes(("." + ts + ".").getBytes(UTF_8));
        return new Parsed(v1, prefix.toByteArray(), ts, PayloadRule.NOT_EVALUATED,
                List.of("webhook-id", "'.'", "webhook-timestamp", "'.'", "raw body"), obs);
    }

    private static String one(RequestBytes req, String name) throws Unchecked {
        List<String> v = req.values(name);
        if (v.isEmpty()) throw new Unchecked(name + " is missing.");
        if (v.size() > 1) throw new Unchecked(name + " appears more than once, so it is ambiguous.");
        return v.get(0);
    }

    private static String unix(String ts) throws Unchecked {
        if (!UNIX.matcher(ts).matches()) throw new Unchecked("The timestamp is not a plain Unix time in seconds.");
        return ts;
    }

    private static byte[] hex(String checked) { return HexFormat.of().parseHex(checked); }

    /** Null unless this is the one canonical Base64 text of 32 bytes. */
    private static byte[] base64(String s) {
        if (!B64.matcher(s).matches()) return null;
        byte[] b = Base64.getDecoder().decode(s);
        return Base64.getEncoder().encodeToString(b).equals(s) ? b : null;
    }

    // ---- crypto --------------------------------------------------------------------------------

    private static HmacKey key(Format format, Secret secret, List<String> obs) throws Unchecked {
        byte[] raw = secret.copy();
        if (format != Format.STANDARD_WEBHOOKS) return new HmacKey(raw);
        byte[] b64 = Arrays.copyOfRange(raw, startsWith(raw, "whsec_") ? 6 : 0, raw.length);
        byte[] decoded = new byte[b64.length]; // own buffer, so that no copy is left unwiped
        try {
            int n = Base64.getDecoder().decode(b64, decoded);
            if (n == 0) throw new Unchecked("The secret is empty after its whsec_ prefix.");
            if (n < 24 || n > 64)
                obs.add("The decoded secret is " + n + " bytes. The specification asks for 24 to 64.");
            return new HmacKey(Arrays.copyOf(decoded, n));
        } catch (IllegalArgumentException e) { // its message can quote part of the secret, so drop it
            throw new Unchecked("The secret is not valid Base64 after the optional whsec_ prefix.");
        } finally {
            Arrays.fill(raw, (byte) 0);
            Arrays.fill(b64, (byte) 0);
            Arrays.fill(decoded, (byte) 0);
        }
    }

    private static boolean matches(Parsed p, HmacKey key, byte[]... body) {
        byte[] expected;
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(key);
            m.update(p.prefix);
            for (byte[] part : body) m.update(part);
            expected = m.doFinal();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 is not available."); // cause dropped on purpose
        }
        boolean ok = false;
        for (byte[] c : p.candidates) ok |= MessageDigest.isEqual(expected, c);
        Arrays.fill(expected, (byte) 0); // a correct signature could be used to forge this message
        return ok;
    }

    private static byte[] sha256(byte[] b) {
        try { return MessageDigest.getInstance("SHA-256").digest(b); }
        catch (GeneralSecurityException e) { throw new IllegalStateException("SHA-256 is not available."); }
    }

    // ---- mismatch evidence ---------------------------------------------------------------------

    /** Tries a few exact changes. Reports one only when the received signature verifies with it. */
    private static List<String> probe(Parsed p, Format format, HmacKey key, Secret secret, byte[] body) {
        List<String> found = new ArrayList<>();
        int n = body.length;
        String with = "The received signature verifies if ";
        if (n >= 2 && body[n - 2] == '\r' && body[n - 1] == '\n' && matches(p, key, Arrays.copyOf(body, n - 2)))
            found.add(with + "the final CRLF is removed from the body.");
        if (n >= 1 && body[n - 1] == '\n' && matches(p, key, Arrays.copyOf(body, n - 1)))
            found.add(with + "the final LF is removed from the body.");
        if (matches(p, key, body, new byte[] {'\n'})) found.add(with + "one LF is added to the end of the body.");
        if (matches(p, key, body, new byte[] {'\r', '\n'})) found.add(with + "one CRLF is added to the end of the body.");
        byte[] lf = crlfToLf(body), crlf = lfToCrlf(lf);
        if (!Arrays.equals(lf, body) && matches(p, key, lf)) found.add(with + "CRLF line endings in the body become LF.");
        if (!Arrays.equals(crlf, body) && matches(p, key, crlf)) found.add(with + "LF line endings in the body become CRLF.");
        if (n >= 3 && body[0] == (byte) 0xEF && body[1] == (byte) 0xBB && body[2] == (byte) 0xBF
                && matches(p, key, Arrays.copyOfRange(body, 3, n)))
            found.add(with + "the UTF-8 byte order mark is removed from the body.");

        byte[] raw = secret.copy(), trimmed = trim(raw);
        boolean differs = trimmed.length > 0 && trimmed.length != raw.length;
        try (HmacKey rawKey = new HmacKey(raw); HmacKey trimmedKey = new HmacKey(trimmed)) {
            if (format == Format.STANDARD_WEBHOOKS) {
                if (matches(p, rawKey, body)) found.add(with + "the secret text is used directly instead of being Base64-decoded.");
            } else if (differs && matches(p, trimmedKey, body)) {
                found.add(with + "surrounding whitespace is removed from the secret.");
            }
        }
        return List.copyOf(found);
    }

    private static byte[] crlfToLf(byte[] b) {
        ByteArrayOutputStream o = new ByteArrayOutputStream(b.length);
        for (int i = 0; i < b.length; i++)
            if (!(b[i] == '\r' && i + 1 < b.length && b[i + 1] == '\n')) o.write(b[i]);
        return o.toByteArray();
    }

    private static byte[] lfToCrlf(byte[] b) {
        ByteArrayOutputStream o = new ByteArrayOutputStream(b.length + 16);
        for (byte x : b) { if (x == '\n') o.write('\r'); o.write(x); }
        return o.toByteArray();
    }

    private static byte[] trim(byte[] b) {
        int s = 0, e = b.length;
        while (s < e && b[s] >= 0 && b[s] <= ' ') s++;
        while (e > s && b[e - 1] >= 0 && b[e - 1] <= ' ') e--;
        return Arrays.copyOfRange(b, s, e);
    }

    // ---- time and facts ------------------------------------------------------------------------

    private static Freshness freshness(String ts, long now, long tolerance) {
        long t = Long.parseLong(ts);
        return t < now - tolerance ? Freshness.TOO_OLD : t > now + tolerance ? Freshness.IN_FUTURE : Freshness.WITHIN_TOLERANCE;
    }

    /** Freshness when no signature could be checked. It comes from an unauthenticated header. */
    private static Freshness headerFreshness(RequestBytes req, Format f, long now, long tolerance) {
        if (f == Format.GITHUB || f == Format.SHOPIFY) return Freshness.NO_SIGNED_TIMESTAMP;
        String ts = rawTimestamp(req, f);
        return ts == null ? Freshness.UNREADABLE : freshness(ts, now, tolerance);
    }

    private static String rawTimestamp(RequestBytes req, Format f) {
        List<String> v = switch (f) {
            case STRIPE -> {
                List<String> t = new ArrayList<>();
                List<String> h = req.values("Stripe-Signature");
                if (h.size() == 1) for (String i : h.get(0).split(",")) if (i.startsWith("t=")) t.add(i.substring(2));
                yield t;
            }
            case SLACK -> req.values("X-Slack-Request-Timestamp");
            case STANDARD_WEBHOOKS -> req.values("webhook-timestamp");
            default -> List.of();
        };
        return v.size() == 1 && UNIX.matcher(v.get(0)).matches() ? v.get(0) : null;
    }

    private static Long age(String ts, long now) { return ts == null ? null : now - Long.parseLong(ts); }

    private static void addLengthObservation(RequestBytes req, byte[] body, List<String> obs) {
        List<String> cl = req.values("Content-Length");
        if (cl.size() == 1 && cl.get(0).matches("[0-9]{1,10}") && Long.parseLong(cl.get(0)) != body.length)
            obs.add("Content-Length says " + cl.get(0) + " bytes but the body has " + body.length + ".");
        if (!req.values("Content-Encoding").isEmpty())
            obs.add("Content-Encoding is set. The body was checked as received, without decompressing it.");
    }

    private static boolean startsWith(byte[] b, String s) {
        byte[] p = s.getBytes(ISO_8859_1);
        return b.length >= p.length && Arrays.equals(b, 0, p.length, p, 0, p.length);
    }
}
