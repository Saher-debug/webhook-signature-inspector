package poc.webhooksig.burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Registration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.WeakHashMap;
import javax.swing.SwingUtilities;

/** Entry point. Uses only Burp's name, user-interface, logging and unload functions. */
public final class WebhookSignatureExtension implements BurpExtension {
    static final String NAME = "Webhook Signature Inspector";

    private final SecretStore secrets = new SecretStore();
    // Weak, so that closing a tab in Burp frees its memory.
    private final Set<SignatureEditor> editors = Collections.synchronizedSet(Collections.newSetFromMap(new WeakHashMap<>()));

    @Override public void initialize(MontoyaApi api) {
        api.extension().setName(NAME);
        Worker worker = new Worker(api.logging());
        Registration tab = api.userInterface().registerHttpRequestEditorProvider(context -> {
            SignatureEditor e = new SignatureEditor(api.userInterface(), secrets, worker, this::secretsChanged);
            editors.add(e);
            return e;
        });
        api.extension().registerUnloadingHandler(() -> {
            tab.deregister();
            secrets.close();
            worker.stop();
            Runnable dispose = () -> { snapshot().forEach(SignatureEditor::dispose); editors.clear(); };
            if (SwingUtilities.isEventDispatchThread()) dispose.run(); else SwingUtilities.invokeLater(dispose);
        });
        api.logging().logToOutput(NAME + " loaded. It is read-only, makes no network requests and stores nothing.");
    }

    private List<SignatureEditor> snapshot() { synchronized (editors) { return new ArrayList<>(editors); } }

    private void secretsChanged(SignatureEditor source) {
        for (SignatureEditor e : snapshot()) if (e != source) e.secretsChanged();
    }
}
