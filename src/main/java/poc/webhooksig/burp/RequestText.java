package poc.webhooksig.burp;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CoderResult;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Turns the request into safe, readable text with highlight positions. Invisible and
 * direction-changing characters are made visible, so that a request cannot disguise itself.
 */
record RequestText(String text, List<Mark> marks, String note) {
    static final int BODY_LIMIT = 16 * 1024;

    record Mark(int start, int end, SignedMap.Kind kind) {}

    static RequestText of(byte[] raw, SignedMap map) {
        StringBuilder out = new StringBuilder();
        List<Mark> marks = new ArrayList<>();
        int at = 0;
        for (SignedMap.Span s : map.spans()) {
            if (s.start() >= map.bodyStart()) break;
            append(out, latin1(raw, at, s.start()), false);
            int from = out.length();
            append(out, latin1(raw, s.start(), s.end()), false);
            marks.add(new Mark(from, out.length(), s.kind()));
            at = s.end();
        }
        append(out, latin1(raw, at, map.bodyStart()), false);

        int size = raw.length - map.bodyStart(), shown = Math.min(size, BODY_LIMIT), from = out.length();
        String body = utf8(raw, map.bodyStart(), shown, shown < size);
        List<String> notes = new ArrayList<>();
        if (body == null) {
            body = latin1(raw, map.bodyStart(), map.bodyStart() + shown);
            notes.add("The body is not UTF-8 text, so each byte is shown as one character.");
        }
        append(out, body, true);
        if (out.length() > from) marks.add(new Mark(from, out.length(), SignedMap.Kind.SIGNED));
        if (shown < size) notes.add(String.format(Locale.ENGLISH, "Showing the first %,d of %,d body bytes. All of them were checked.", shown, size));
        return new RequestText(out.toString(), List.copyOf(marks), String.join(" ", notes));
    }

    private static String latin1(byte[] b, int from, int to) { return new String(b, from, to - from, StandardCharsets.ISO_8859_1); }

    /** Null if the bytes are not UTF-8. A character cut off by the display limit is dropped. */
    private static String utf8(byte[] b, int from, int length, boolean cut) {
        CharBuffer out = CharBuffer.allocate(length + 1);
        CoderResult r = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(b, from, length), out, !cut);
        return r.isError() ? null : out.flip().toString();
    }

    private static void append(StringBuilder out, String s, boolean body) {
        for (int i = 0; i < s.length(); ) {
            int c = s.codePointAt(i);
            i += Character.charCount(c);
            if (c == '\n' || c == '\t') out.append((char) c);
            else if (c == '\r') { if (body) out.append("⟨CR⟩"); else if (i >= s.length() || s.charAt(i) != '\n') out.append("⟨CR⟩"); }
            else if (c < 0x20 || c >= 0x7F && c < 0xA0 || c == 0x2028 || c == 0x2029 || Character.getType(c) == Character.FORMAT)
                out.append(String.format(Locale.ENGLISH, "⟨%02X⟩", c));
            else out.appendCodePoint(c);
        }
    }
}
