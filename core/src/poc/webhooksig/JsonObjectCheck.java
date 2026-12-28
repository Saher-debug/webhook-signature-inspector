package poc.webhooksig;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.StandardCharsets;
import java.util.BitSet;

/**
 * Decides whether bytes are exactly one RFC 8259 JSON object whose first byte is '{'.
 * It only answers yes or no: nothing is parsed into objects, and it uses no recursion, so
 * deeply nested hostile input cannot overflow the stack.
 */
final class JsonObjectCheck {
    private final byte[] b;
    private int i;

    private JsonObjectCheck(byte[] b) { this.b = b; }

    static boolean isObject(byte[] body) {
        return body.length > 0 && body[0] == '{' && isUtf8(body) && new JsonObjectCheck(body).document();
    }

    private static boolean isUtf8(byte[] body) {
        CharsetDecoder d = StandardCharsets.UTF_8.newDecoder(); // reports malformed input by default
        ByteBuffer in = ByteBuffer.wrap(body);
        CharBuffer out = CharBuffer.allocate(4096);
        while (true) {
            var r = d.decode(in, out, true);
            if (r.isError()) return false;
            if (r.isUnderflow()) return true;
            out.clear();
        }
    }

    private boolean document() {
        BitSet isObject = new BitSet(); // one bit per open container: set = object, clear = array
        int depth = 0;
        while (true) {
            // A value is expected here.
            space();
            int c = peek();
            if (c == '{' || c == '[') {
                i++;
                isObject.set(depth++, c == '{');
                space();
                if (peek() == (c == '{' ? '}' : ']')) { i++; depth--; }
                else if (c == '[' || key()) continue;
                else return false;
            } else if (!scalar(c)) return false;

            // A value has just ended.
            while (true) {
                space();
                if (depth == 0) return i == b.length;
                boolean object = isObject.get(depth - 1);
                c = peek();
                if (c == ',') {
                    i++;
                    space();
                    if (object && !key()) return false;
                    break;
                }
                if (c != (object ? '}' : ']')) return false;
                i++;
                depth--;
            }
        }
    }

    private boolean key() {
        if (!string()) return false;
        space();
        if (peek() != ':') return false;
        i++;
        return true;
    }

    private boolean scalar(int c) {
        return switch (c) {
            case '"' -> string();
            case 't' -> word("true");
            case 'f' -> word("false");
            case 'n' -> word("null");
            default -> number();
        };
    }

    private boolean string() {
        if (peek() != '"') return false;
        i++;
        while (i < b.length) {
            int c = b[i++] & 0xFF;
            if (c == '"') return true;
            if (c < 0x20) return false;
            if (c != '\\') continue;
            c = peek();
            i++;
            if (c == 'u') {
                for (int n = 0; n < 4; n++, i++) if (Character.digit(asciiOrNul(), 16) < 0) return false;
            } else if (c < 0 || "\"\\/bfnrt".indexOf(c) < 0) return false;
        }
        return false;
    }

    private boolean number() {
        if (peek() == '-') i++;
        if (peek() == '0') i++;
        else if (!digits()) return false;
        if (peek() == '.') { i++; if (!digits()) return false; }
        if (peek() == 'e' || peek() == 'E') {
            i++;
            if (peek() == '+' || peek() == '-') i++;
            return digits();
        }
        return true;
    }

    private boolean digits() {
        int from = i;
        while (peek() >= '0' && peek() <= '9') i++;
        return i > from;
    }

    private boolean word(String w) {
        for (int n = 0; n < w.length(); n++, i++) if (peek() != w.charAt(n)) return false;
        return true;
    }

    private void space() {
        while (peek() == ' ' || peek() == '\t' || peek() == '\n' || peek() == '\r') i++;
    }

    private int peek() { return i < b.length ? b[i] & 0xFF : -1; }

    private char asciiOrNul() { return i < b.length && b[i] > 0 ? (char) b[i] : '\0'; }
}
