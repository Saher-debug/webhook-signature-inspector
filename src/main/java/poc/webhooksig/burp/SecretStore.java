package poc.webhooksig.burp;

import java.util.EnumMap;
import java.util.Map;
import poc.webhooksig.Format;
import poc.webhooksig.Secret;

/** One secret per format, in memory only. Shared by all tabs; emptied when the extension unloads. */
final class SecretStore {
    private final Map<Format, Secret> secrets = new EnumMap<>(Format.class);
    private boolean closed;

    /** Always wipes the given characters. An empty value clears the stored secret. */
    synchronized void set(Format format, char[] typed) {
        boolean empty = typed.length == 0;
        Secret next = new Secret(typed);
        clear(format);
        if (empty || closed) next.close(); else secrets.put(format, next);
    }

    synchronized void clear(Format format) {
        Secret old = secrets.remove(format);
        if (old != null) old.close();
    }

    synchronized Secret get(Format format) { return secrets.get(format); }
    synchronized boolean has(Format format) { return secrets.containsKey(format); }

    synchronized void close() {
        closed = true;
        secrets.values().forEach(Secret::close);
        secrets.clear();
    }
}
