package poc.webhooksig.burp;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import poc.webhooksig.Format;

/**
 * Locates, inside the raw request, the bytes that a signature covers. It decides nothing about
 * validity: the tests check it against the verifier, byte by byte.
 */
final class SignedMap {
    enum Kind { SIGNED, SIGNATURE }

    /** A half-open byte range of the raw request. */
    record Span(int start, int end, Kind kind) {}

    /** One piece of the signed content, in order: fixed text, a byte range, or a missing value. */
    record Part(String label, String fixedText, int start, int end) {
        boolean isFixed() { return fixedText != null; }
        boolean isMissing() { return fixedText == null && start < 0; }
        int length() { return isFixed() ? fixedText.length() : end - start; }
    }

    private record Value(int start, int end) {}

    private final byte[] raw;
    private final String head;
    private final int bodyStart;
    private final List<Part> parts = new ArrayList<>();
    private final List<Span> spans = new ArrayList<>();

    private SignedMap(byte[] raw, String head) { this.raw = raw; this.head = head; this.bodyStart = head.length(); }

    /** @return null if the request has no complete header block */
    static SignedMap of(byte[] raw, Format format) {
        int end = -1;
        for (int i = 0; i + 3 < raw.length && end < 0; i++)
            if (raw[i] == '\r' && raw[i + 1] == '\n' && raw[i + 2] == '\r' && raw[i + 3] == '\n') end = i + 4;
        if (end < 0) return null;
        SignedMap m = new SignedMap(raw, new String(raw, 0, end, StandardCharsets.ISO_8859_1));
        switch (format) {
            case STRIPE -> m.stripe();
            case GITHUB -> m.signature(m.after(m.header("X-Hub-Signature-256"), "sha256="));
            case SHOPIFY -> m.signature(m.header("X-Shopify-Hmac-Sha256"));
            case SLACK -> {
                m.fixed("version", "v0:");
                m.value("timestamp", m.header("X-Slack-Request-Timestamp"));
                m.fixed("separator", ":");
                m.signature(m.after(m.header("X-Slack-Signature"), "v0="));
            }
            case STANDARD_WEBHOOKS -> {
                m.value("message ID", m.header("webhook-id"));
                m.fixed("separator", ".");
                m.value("timestamp", m.header("webhook-timestamp"));
                m.fixed("separator", ".");
                for (Value v : m.split(m.header("webhook-signature"), ' ')) m.signature(m.after(v, "v1,"));
            }
        }
        m.value("raw body", new Value(end, raw.length));
        return m;
    }

    List<Part> parts() { return List.copyOf(parts); }
    /** Ranges to highlight, in request order. */
    List<Span> spans() { return spans.stream().sorted((a, b) -> Integer.compare(a.start, b.start)).toList(); }
    int bodyStart() { return bodyStart; }

    /** The exact signed bytes, or null if a part is missing. */
    byte[] assemble() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (Part p : parts) {
            if (p.isMissing()) return null;
            if (p.isFixed()) out.writeBytes(p.fixedText.getBytes(StandardCharsets.ISO_8859_1));
            else out.write(raw, p.start, p.end - p.start);
        }
        return out.toByteArray();
    }

    private void stripe() {
        Value time = null;
        int times = 0;
        for (Value item : split(header("Stripe-Signature"), ',')) {
            Value t = after(item, "t=");
            if (t != null) { time = t; times++; }
            signature(after(item, "v1="));
        }
        value("timestamp", times == 1 ? time : null);
        fixed("separator", ".");
    }

    private void fixed(String label, String text) { parts.add(new Part(label, text, -1, -1)); }

    private void value(String label, Value v) {
        parts.add(new Part(label, null, v == null ? -1 : v.start, v == null ? -1 : v.end));
        if (v != null && v.end > v.start) spans.add(new Span(v.start, v.end, Kind.SIGNED));
    }

    private void signature(Value v) { if (v != null && v.end > v.start) spans.add(new Span(v.start, v.end, Kind.SIGNATURE)); }

    /** The value of a header that occurs exactly once; otherwise null, because the source is ambiguous. */
    private Value header(String name) {
        Value found = null;
        for (int line = head.indexOf("\r\n") + 2; line < head.length() - 2; ) {
            int end = head.indexOf("\r\n", line), colon = head.indexOf(':', line);
            if (colon > line && colon < end && head.substring(line, colon).equalsIgnoreCase(name)) {
                if (found != null) return null;
                int a = colon + 1, b = end;
                while (a < b && (head.charAt(a) == ' ' || head.charAt(a) == '\t')) a++;
                while (b > a && (head.charAt(b - 1) == ' ' || head.charAt(b - 1) == '\t')) b--;
                found = new Value(a, b);
            }
            line = end + 2;
        }
        return found;
    }

    private Value after(Value v, String prefix) {
        return v != null && v.end - v.start >= prefix.length() && head.startsWith(prefix, v.start) ? new Value(v.start + prefix.length(), v.end) : null;
    }

    private List<Value> split(Value v, char separator) {
        List<Value> out = new ArrayList<>();
        if (v == null) return out;
        int from = v.start;
        for (int i = v.start; i <= v.end; i++) if (i == v.end || head.charAt(i) == separator) { out.add(new Value(from, i)); from = i + 1; }
        return out;
    }
}
