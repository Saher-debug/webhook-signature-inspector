package poc.webhooksig.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Registration;
import burp.api.montoya.extension.Extension;
import burp.api.montoya.extension.ExtensionUnloadingHandler;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.HttpRequestEditorProvider;
import java.awt.Font;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * Imitates the parts of Burp that the extension uses. Any other call fails the test, which proves
 * that the extension uses nothing else. This is NOT Burp, so it cannot show how Burp itself behaves.
 */
final class FakeBurp {
    final Set<String> calls = Collections.synchronizedSet(new TreeSet<>());
    final List<String> errors = Collections.synchronizedList(new ArrayList<>());
    HttpRequestEditorProvider provider;
    ExtensionUnloadingHandler unload;
    boolean registered;
    String name;

    interface Answer { Object to(Method m, Object[] a) throws Throwable; }

    <T> T fake(Class<T> type, Answer answer) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (self, m, a) -> {
            switch (m.getName()) {
                case "toString": return type.getSimpleName();
                case "hashCode": return System.identityHashCode(self);
                case "equals": return self == a[0];
                default: calls.add(type.getSimpleName() + "." + m.getName()); return answer.to(m, a);
            }
        }));
    }

    static Object refuse(Method m) { throw new AssertionError("unexpected use of Burp: " + m); }

    MontoyaApi api() {
        Extension extension = fake(Extension.class, (m, a) -> switch (m.getName()) {
            case "setName" -> { name = (String) a[0]; yield null; }
            case "registerUnloadingHandler" -> { unload = (ExtensionUnloadingHandler) a[0]; yield fake(Registration.class, (n, b) -> refuse(n)); }
            default -> refuse(m);
        });
        Logging logging = fake(Logging.class, (m, a) -> switch (m.getName()) {
            case "logToOutput" -> null;
            case "logToError" -> { java.io.StringWriter w = new java.io.StringWriter(); w.append(String.valueOf(a[0]));
                if (a.length > 1) ((Throwable) a[1]).printStackTrace(new java.io.PrintWriter(w)); errors.add(w.toString()); yield null; }
            default -> refuse(m);
        });
        UserInterface ui = fake(UserInterface.class, (m, a) -> switch (m.getName()) {
            case "registerHttpRequestEditorProvider" -> { provider = (HttpRequestEditorProvider) a[0]; registered = true;
                yield fake(Registration.class, (n, b) -> { if (!n.getName().equals("deregister")) refuse(n); registered = false; return null; }); }
            case "applyThemeToComponent" -> null;
            case "currentEditorFont" -> new Font(Font.MONOSPACED, Font.PLAIN, 13);
            default -> refuse(m);
        });
        return fake(MontoyaApi.class, (m, a) -> switch (m.getName()) {
            case "extension" -> extension;
            case "logging" -> logging;
            case "userInterface" -> ui;
            default -> refuse(m);
        });
    }

    SignatureEditor open() { return (SignatureEditor) provider.provideHttpRequestEditor(fake(EditorCreationContext.class, (m, a) -> refuse(m))); }

    HttpRequestResponse message(byte[] raw) { return message(raw, null); }

    /** @param otherBody a body that differs from the raw request, to imitate inconsistent data */
    HttpRequestResponse message(byte[] raw, byte[] otherBody) {
        String s = new String(raw, StandardCharsets.ISO_8859_1);
        int end = s.indexOf("\r\n\r\n");
        List<HttpHeader> headers = new ArrayList<>();
        for (String line : s.substring(0, Math.max(end, 0)).split("\r\n")) {
            int colon = line.indexOf(':');
            if (colon > 0) headers.add(fake(HttpHeader.class, (m, a) -> m.getName().equals("name") ? line.substring(0, colon) : refuse(m)));
        }
        byte[] body = otherBody != null ? otherBody : end < 0 ? new byte[0] : Arrays.copyOfRange(raw, end + 4, raw.length);
        HttpRequest request = fake(HttpRequest.class, (m, a) -> switch (m.getName()) {
            case "headers" -> headers;
            case "toByteArray" -> bytes(raw);
            case "body" -> bytes(body);
            default -> refuse(m);
        });
        return fake(HttpRequestResponse.class, (m, a) -> m.getName().equals("request") ? request : refuse(m));
    }

    private ByteArray bytes(byte[] b) {
        return fake(ByteArray.class, (m, a) -> switch (m.getName()) {
            case "length" -> b.length;
            case "getBytes" -> b.clone();
            default -> refuse(m);
        });
    }
}
