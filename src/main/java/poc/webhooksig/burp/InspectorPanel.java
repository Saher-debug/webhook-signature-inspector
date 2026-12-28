package poc.webhooksig.burp;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Rectangle;
import java.awt.Shape;
import java.util.List;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.DefaultComboBoxModel;
import javax.swing.DefaultListCellRenderer;
import javax.swing.Icon;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.Scrollable;
import javax.swing.UIManager;
import javax.swing.text.BadLocationException;
import javax.swing.text.DefaultHighlighter.DefaultHighlightPainter;
import javax.swing.text.JTextComponent;
import javax.swing.text.View;
import poc.webhooksig.Format;

/** The tab's contents. Plain Swing with no Burp types. Use it only on the user-interface thread. */
@SuppressWarnings("serial")
final class InspectorPanel extends JPanel {
    final JComboBox<Format> format = new JComboBox<>() {
        @Override public Dimension getMinimumSize() { // gives way to the secret field in a very narrow pane
            Dimension d = getPreferredSize();
            return new Dimension(Math.min(d.width, d.height * 3), d.height);
        }
    };
    final SecretField secret = new SecretField();
    final JButton check = new JButton("Check"), clear = new JButton("Clear secret");
    final WrapText secretStatus = new WrapText();
    final StatusRow signature = new StatusRow("Signature"), freshness = new StatusRow("Freshness"),
            payload = new StatusRow("Payload"), body = new StatusRow("Body received"),
            evidence = new StatusRow("Evidence"), notes = new StatusRow("Also noted");
    final PartsStrip strip = new PartsStrip();
    final WrapText request = new WrapText();
    final WrapText requestNote = new WrapText();
    private final WrapText hint = new WrapText();
    private final JLabel resultsTitle = label("Results"), partsTitle = label("What is signed"), requestTitle = label("Where it is in the request");
    private final JSplitPane split;
    private final JScrollPane top, lower;
    private RequestText shown;
    private boolean updating, divided;

    /**
     * @param onFormat the user picked another format
     * @param onSecret the user submitted a secret; the receiver must wipe it
     * @param onClear  the user asked to clear the secret
     */
    InspectorPanel(Consumer<Format> onFormat, BiConsumer<Format, char[]> onSecret, Consumer<Format> onClear) {
        super(new BorderLayout());
        format.setRenderer(new DefaultListCellRenderer() {
            @Override public Component getListCellRendererComponent(JList<?> l, Object v, int i, boolean s, boolean f) {
                return super.getListCellRendererComponent(l, v instanceof Format x ? Wording.name(x) : "", i, s, f);
            }
        });
        format.addActionListener(e -> { if (!updating && selected() != null) { secret.wipe(); onFormat.accept(selected()); } });
        Runnable submit = () -> { char[] typed = secret.take(); if (typed.length > 0 && selected() != null) onSecret.accept(selected(), typed); };
        check.addActionListener(e -> submit.run());
        secret.addActionListener(e -> submit.run());
        clear.addActionListener(e -> { secret.wipe(); if (selected() != null) onClear.accept(selected()); secret.requestFocusInWindow(); });
        check.setToolTipText("Check the signature with this secret");
        clear.setToolTipText("Remove the secret for this format from memory");
        format.getAccessibleContext().setAccessibleName("Webhook format");
        secret.getAccessibleContext().setAccessibleName("Signing secret");
        secretStatus.getAccessibleContext().setAccessibleName("Secret status");
        hint.getAccessibleContext().setAccessibleName("About the highlighting");
        requestNote.getAccessibleContext().setAccessibleName("About the request text");

        Column results = new Column();
        results.setBorder(BorderFactory.createEmptyBorder(8, 12, 8, 12));

        Column map = new Column();
        map.setBorder(BorderFactory.createEmptyBorder(8, 12, 6, 12));
        request.setWrapStyleWord(false);
        request.setOpaque(true);
        request.getAccessibleContext().setAccessibleName("Request with signed parts highlighted");
        results.stack(resultsTitle, signature, evidence, freshness, payload, notes, body);
        map.stack(partsTitle, strip, spaced(requestTitle, 10), legend(), hint, requestNote, request);
        top = scroll(results);
        lower = scroll(map);
        split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, top, lower);
        split.setResizeWeight(.4);
        split.setBorder(BorderFactory.createEmptyBorder());
        add(toolbar(), BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);
        hint.setText("Header values that are not marked can be changed without breaking the signature.");
        secretHeld(false);
        reset();
        restyle();
    }

    Format selected() { return (Format) format.getSelectedItem(); }

    /** Offers the formats found in the request and keeps the current choice if it is still possible. */
    void formats(List<Format> found, Format choice) {
        updating = true;
        format.setModel(new DefaultComboBoxModel<>(found.toArray(Format[]::new)));
        format.setSelectedItem(choice);
        format.setEnabled(found.size() > 1);
        updating = false;
    }

    void secretHeld(boolean held) {
        clear.setEnabled(held);
        secretStatus.setText(held ? "Secret for " + Wording.name(selected()) + " is held in memory until you clear it or unload the extension."
                : "No secret entered. It would be kept in memory only.");
    }

    void busy() {
        reset();
        signature.show(new Wording.Line(Wording.Tone.NEUTRAL, "Checking…", ""));
    }

    void failed(String message) {
        reset();
        signature.show(new Wording.Line(Wording.Tone.WARN, "Not checked", message));
    }

    private void reset() {
        Wording.Line none = new Wording.Line(Wording.Tone.NEUTRAL, "–", "");
        for (StatusRow r : List.of(signature, freshness, payload, body)) r.show(none);
        evidence.setVisible(false);
        notes.setVisible(false);
        strip.show(List.of());
        text(null);
    }

    void show(Analysis a) {
        if (a.problem() != null) { failed(a.problem()); return; }
        signature.show(Wording.signature(a));
        freshness.show(Wording.freshness(a));
        payload.show(Wording.payload(a));
        body.show(Wording.body(a));
        evidence.setVisible(!a.report().evidence().isEmpty());
        if (evidence.isVisible()) evidence.show(new Wording.Line(Wording.Tone.WARN, "Proven difference", Wording.bullets(a.report().evidence())));
        List<String> other = Wording.notes(a);
        notes.setVisible(!other.isEmpty());
        if (notes.isVisible()) notes.show(new Wording.Line(Wording.Tone.NEUTRAL, "For information", Wording.bullets(other)));
        strip.show(a.parts());
        text(a.text());
        top.getVerticalScrollBar().setValue(0);
        lower.getVerticalScrollBar().setValue(0);
        if (!divided && split.getHeight() > 0) { divided = true; split.setDividerLocation(Math.min(split.getTopComponent().getPreferredSize().height + 4, split.getHeight() * 55 / 100)); }
        revalidate();
    }

    /** Removes everything that came from a request, and anything typed in the secret field. */
    void dispose() {
        secret.wipe();
        reset();
        for (Component c : List.of(secret, check, clear, format)) c.setEnabled(false);
        secretStatus.setText("The extension has been unloaded.");
    }

    private void text(RequestText t) {
        shown = t;
        request.setText(t == null ? "" : t.text());
        requestNote.setText(t == null ? "" : t.note());
        requestNote.setVisible(t != null && !t.note().isEmpty());
        highlight();
    }

    private void highlight() {
        request.getHighlighter().removeAllHighlights();
        if (shown == null) return;
        Palette p = Palette.of(request);
        try {
            for (RequestText.Mark m : shown.marks())
                request.getHighlighter().addHighlight(m.start(), m.end(), new Underlined(p, m.kind() == SignedMap.Kind.SIGNED));
        } catch (BadLocationException e) {
            throw new IllegalStateException("The highlights do not fit the text.");
        }
    }

    /** Applied after Burp's own theming, and again when the user changes Burp's theme. */
    void restyle() {
        Font base = UIManager.getFont("Label.font");
        if (base != null) for (JLabel l : List.of(resultsTitle, partsTitle, requestTitle)) l.setFont(base.deriveFont(Font.BOLD, base.getSize2D() * 1.1f));
        if (base != null) { strip.setFont(base); requestNote.setFont(base); hint.setFont(base); secretStatus.setFont(base.deriveFont(base.getSize2D() * .92f)); }
        Color field = UIManager.getColor("TextArea.background");
        if (field != null) request.setBackground(field);
        request.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createLineBorder(Palette.of(this).outline()), BorderFactory.createEmptyBorder(6, 8, 6, 8)));
        strip.setForeground(UIManager.getColor("Label.foreground"));
        for (StatusRow r : List.of(signature, freshness, payload, body, evidence, notes)) r.restyle();
        highlight();
    }

    void editorFont(Font f) { if (f != null) request.setFont(f); }

    @Override public void updateUI() {
        super.updateUI();
        if (notes != null) javax.swing.SwingUtilities.invokeLater(this::restyle);
    }

    private static JScrollPane scroll(Component c) {
        JScrollPane p = new JScrollPane(c, JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED, JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        p.setBorder(BorderFactory.createEmptyBorder());
        p.getVerticalScrollBar().setUnitIncrement(16);
        p.setMinimumSize(new Dimension(50, 60));
        return p;
    }

    private JPanel toolbar() {
        JPanel p = new JPanel(new GridBagLayout());
        p.setBorder(BorderFactory.createCompoundBorder(new BottomLine(), BorderFactory.createEmptyBorder(8, 12, 7, 12)));
        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(0, 0, 0, 8);
        p.add(format, c);
        JLabel l = label("Signing secret");
        l.setLabelFor(secret);
        p.add(l, c);
        c.weightx = 1;
        c.gridwidth = GridBagConstraints.REMAINDER;
        c.fill = GridBagConstraints.HORIZONTAL;
        c.insets = new Insets(0, 0, 0, 0);
        p.add(secret, c);
        // The second row keeps the buttons and the status usable in a narrow pane.
        JPanel second = new JPanel(new BorderLayout(12, 0));
        second.setOpaque(false);
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.TRAILING, 0, 0));
        buttons.setOpaque(false);
        buttons.add(check);
        buttons.add(javax.swing.Box.createHorizontalStrut(8));
        buttons.add(clear);
        JPanel side = new JPanel(new BorderLayout());
        side.setOpaque(false);
        side.add(buttons, BorderLayout.NORTH);
        second.add(secretStatus, BorderLayout.CENTER);
        second.add(side, BorderLayout.EAST);
        c.gridy = 1;
        c.insets = new Insets(7, 0, 0, 0);
        p.add(second, c);
        return p;
    }

    private JPanel legend() {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEADING, 0, 3));
        p.setOpaque(false);
        String[] text = {"Signed", "The signature itself", "Not signed"};
        for (int i = 0; i < 3; i++) {
            JLabel l = label(text[i]);
            l.setIcon(new Swatch(i));
            l.setIconTextGap(5);
            l.setBorder(BorderFactory.createEmptyBorder(0, 0, 0, 16));
            p.add(l);
        }
        return p;
    }

    private static JLabel label(String text) {
        JLabel l = new JLabel();
        l.putClientProperty("html.disable", Boolean.TRUE);
        l.setText(text);
        return l;
    }

    private static JLabel spaced(JLabel l, int above) { l.setBorder(BorderFactory.createEmptyBorder(above, 0, 0, 0)); return l; }

    /** A solid line under signed text and a dashed one under the signature, so that colour is not the only difference. */
    private static void underline(Graphics g, Palette p, boolean signed, int x, int y, int width) {
        g.setColor(signed ? p.signedLine() : p.signatureLine());
        if (signed) { g.fillRect(x, y, width, 2); return; }
        for (int at = 0; at < width; at += 6) g.fillRect(x + at, y, Math.min(4, width - at), 2);
    }

    private static final class Underlined extends DefaultHighlightPainter {
        private final Palette palette;
        private final boolean signed;

        Underlined(Palette palette, boolean signed) {
            super(signed ? palette.signed() : palette.signature());
            this.palette = palette;
            this.signed = signed;
        }

        @Override public Shape paintLayer(Graphics g, int from, int to, Shape line, JTextComponent c, View view) {
            Shape painted = super.paintLayer(g, from, to, line, c, view);
            if (painted != null) {
                Rectangle r = painted.getBounds();
                underline(g, palette, signed, r.x, r.y + r.height - 2, r.width);
            }
            return painted;
        }
    }

    private final class Swatch implements Icon {
        private final int kind;
        Swatch(int kind) { this.kind = kind; }
        @Override public int getIconWidth() { return 13; }
        @Override public int getIconHeight() { return 13; }
        @Override public void paintIcon(Component c, Graphics g, int x, int y) {
            Palette p = Palette.of(request);
            Color fill = kind == 0 ? p.signed() : kind == 1 ? p.signature() : request.getBackground();
            g.setColor(fill);
            g.fillRect(x, y, 13, 13);
            g.setColor(p.tone(Wording.Tone.NEUTRAL));
            g.drawRect(x, y, 12, 12);
            if (kind < 2) underline(g, p, kind == 0, x + 1, y + 10, 11);
        }
    }

    private static final class BottomLine extends javax.swing.border.AbstractBorder {
        @Override public void paintBorder(Component c, Graphics g, int x, int y, int w, int h) {
            g.setColor(Palette.of(c).outline());
            g.drawLine(x, y + h - 1, x + w, y + h - 1);
        }
        @Override public Insets getBorderInsets(Component c) { return new Insets(0, 0, 1, 0); }
    }

    /** A vertical stack that always takes the width of its viewport, so that text wraps. */
    private static final class Column extends JPanel implements Scrollable {
        Column() { super(new GridBagLayout()); }

        void stack(Component... all) {
            GridBagConstraints c = new GridBagConstraints();
            c.gridx = 0;
            c.weightx = 1;
            c.fill = GridBagConstraints.HORIZONTAL;
            c.anchor = GridBagConstraints.NORTH;
            c.insets = new Insets(0, 0, 3, 0);
            for (Component x : all) add(x, c);
            c.weighty = 1;
            JPanel rest = new JPanel();
            rest.setOpaque(false);
            rest.setPreferredSize(new Dimension(0, 0));
            add(rest, c);
        }

        @Override public Dimension getPreferredScrollableViewportSize() { return getPreferredSize(); }
        @Override public int getScrollableUnitIncrement(Rectangle r, int o, int d) { return 16; }
        @Override public int getScrollableBlockIncrement(Rectangle r, int o, int d) { return r.height - 16; }
        @Override public boolean getScrollableTracksViewportWidth() { return true; }
        @Override public boolean getScrollableTracksViewportHeight() { return getParent() != null && getParent().getHeight() > getPreferredSize().height; }
    }
}
