package poc.webhooksig.burp;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;
import java.awt.Component;
import java.awt.event.HierarchyEvent;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Future;
import java.util.function.Consumer;
import javax.swing.SwingUtilities;
import poc.webhooksig.Format;
import poc.webhooksig.RequestBytes;

/** The read-only request tab. It never changes a message: Burp always gets back what it gave. */
final class SignatureEditor implements ExtensionProvidedHttpRequestEditor {
    static final String CAPTION = "Webhook signature";

    private final SecretStore secrets;
    private final Worker worker;
    private final InspectorPanel panel;

    // Used only on the user-interface thread, except the volatile field.
    private volatile HttpRequestResponse current;
    private long latest;
    private boolean stale, disposed;
    private Future<?> running;

    SignatureEditor(UserInterface ui, SecretStore secrets, Worker worker, Consumer<SignatureEditor> secretsChanged) {
        this.secrets = secrets;
        this.worker = worker;
        panel = new InspectorPanel(f -> start(), (f, typed) -> { if (store(f, typed)) { start(); secretsChanged.accept(this); } },
                f -> { secrets.clear(f); start(); secretsChanged.accept(this); });
        ui.applyThemeToComponent(panel);
        panel.restyle();
        panel.editorFont(ui.currentEditorFont());
        panel.addHierarchyListener(e -> {
            if ((e.getChangeFlags() & HierarchyEvent.SHOWING_CHANGED) != 0 && panel.isShowing() && stale) start();
        });
    }

    private boolean store(Format f, char[] typed) {
        try {
            secrets.set(f, typed);
            return true;
        } catch (IllegalArgumentException e) {
            panel.failed(e.getMessage());
            return false;
        }
    }

    static List<Format> formats(HttpRequestResponse message) {
        List<Format> found = new ArrayList<>();
        HttpRequest request = message == null ? null : message.request();
        if (request == null) return found;
        List<HttpHeader> headers = request.headers();
        for (Format f : Format.values())
            for (HttpHeader h : headers)
                if (Wording.header(f).equalsIgnoreCase(h.name())) { found.add(f); break; }
        return found;
    }

    @Override public boolean isEnabledFor(HttpRequestResponse message) {
        try {
            return !formats(message).isEmpty();
        } catch (RuntimeException e) { // never disturb Burp's own editor
            worker.report(e);
            return false;
        }
    }

    @Override public void setRequestResponse(HttpRequestResponse message) {
        current = message;
        if (SwingUtilities.isEventDispatchThread()) load(); else SwingUtilities.invokeLater(this::load);
    }

    private void load() {
        if (disposed) return;
        List<Format> found = formats(current);
        Format keep = panel.selected();
        panel.formats(found, found.contains(keep) ? keep : found.isEmpty() ? null : found.get(0));
        start();
    }

    /** Checks the current message in the background. Only the newest check may update the tab. */
    private void start() {
        if (disposed) return;
        stale = false;
        long id = ++latest;
        if (running != null) running.cancel(false);
        Format format = panel.selected();
        HttpRequestResponse message = current;
        if (format == null || message == null) { panel.failed("This request has no supported webhook signature header."); return; }
        panel.secretHeld(secrets.has(format));
        panel.busy();
        running = worker.submit(() -> {
            Analysis result;
            try {
                result = analyse(message.request(), format);
            } catch (Throwable t) { // including out of memory: say so instead of showing an old result
                worker.report(t);
                result = Analysis.problem(format, "The check failed. See this extension's Errors tab in Burp.");
            }
            Analysis done = result;
            SwingUtilities.invokeLater(() -> { if (id == latest && !disposed) panel.show(done); });
        });
    }

    private Analysis analyse(HttpRequest request, Format format) {
        var bytes = request.toByteArray();
        if (bytes.length() > RequestBytes.MAX_BYTES)
            return Analysis.problem(format, "This request is larger than the 16 MiB limit, so it was not checked.");
        return Analysis.of(format, bytes.getBytes(), request.body().getBytes(), secrets.get(format), System.currentTimeMillis() / 1000);
    }

    /** A secret was added or removed in another tab. Hidden tabs wait until they are shown again. */
    void secretsChanged() {
        if (disposed) return;
        if (panel.isShowing()) start(); else stale = true;
    }

    /** Called on unload: drops every reference to requests and wipes the typed secret. */
    void dispose() {
        disposed = true;
        latest++;
        current = null;
        if (running != null) running.cancel(false);
        running = null;
        panel.dispose();
    }

    @Override public HttpRequest getRequest() { HttpRequestResponse c = current; return c == null ? null : c.request(); }
    @Override public String caption() { return CAPTION; }
    @Override public Component uiComponent() { return panel; }
    @Override public Selection selectedData() { return null; }
    @Override public boolean isModified() { return false; }

    InspectorPanel panel() { return panel; }
}
