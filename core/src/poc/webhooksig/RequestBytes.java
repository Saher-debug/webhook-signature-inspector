package poc.webhooksig;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Splits a raw HTTP/1 request at the first CRLFCRLF. The body is never decoded to text,
 * trimmed or re-serialised: it is the exact byte range that follows the header block.
 */
public final class RequestBytes {
    public static final int MAX_BYTES = 16 * 1024 * 1024;

    private record Header(String name, String value) {}

    private final List<Header> headers;
    private final byte[] body;

    private RequestBytes(List<Header> headers, byte[] body) { this.headers = headers; this.body = body; }

    public static RequestBytes parse(byte[] raw) {
        if (raw.length > MAX_BYTES) throw new IllegalArgumentException("Request is larger than the size limit");
        int end = -1;
        for (int i = 0; i + 3 < raw.length; i++) {
            if (raw[i] == '\r' && raw[i + 1] == '\n' && raw[i + 2] == '\r' && raw[i + 3] == '\n') { end = i; break; }
        }
        if (end < 0) throw new IllegalArgumentException("No complete CRLF-terminated header block");
        String[] lines = new String(raw, 0, end, StandardCharsets.ISO_8859_1).split("\r\n", -1);
        List<Header> headers = new ArrayList<>();
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon <= 0 || lines[i].charAt(0) == ' ' || lines[i].charAt(0) == '\t')
                throw new IllegalArgumentException("Malformed header line " + i);
            headers.add(new Header(lines[i].substring(0, colon), trimOws(lines[i].substring(colon + 1))));
        }
        return new RequestBytes(headers, Arrays.copyOfRange(raw, end + 4, raw.length));
    }

    /** Every value of a header, in order. Names are case-insensitive. */
    List<String> values(String name) {
        List<String> out = new ArrayList<>();
        for (Header h : headers) if (h.name.equalsIgnoreCase(name)) out.add(h.value);
        return out;
    }

    /** Copy, so that callers cannot change the bytes that are verified. */
    public byte[] body() { return body.clone(); }

    byte[] bodyInternal() { return body; }

    private static String trimOws(String s) {
        int a = 0, b = s.length();
        while (a < b && (s.charAt(a) == ' ' || s.charAt(a) == '\t')) a++;
        while (b > a && (s.charAt(b - 1) == ' ' || s.charAt(b - 1) == '\t')) b--;
        return s.substring(a, b);
    }
}
