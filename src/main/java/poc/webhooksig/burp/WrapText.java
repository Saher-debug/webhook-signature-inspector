package poc.webhooksig.burp;

import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.text.DefaultCaret;

/** Selectable, wrapping, plain text. A text area never interprets HTML, unlike a label. */
@SuppressWarnings("serial")
final class WrapText extends JTextArea {
    WrapText() {
        setEditable(false);
        setLineWrap(true);
        setWrapStyleWord(true);
        setOpaque(false);
        setBorder(null);
        setMargin(new java.awt.Insets(0, 0, 0, 0));
        DefaultCaret still = new DefaultCaret();
        still.setUpdatePolicy(DefaultCaret.NEVER_UPDATE); // new text must not scroll the surrounding pane
        setCaret(still);
    }

    @Override public void setBounds(int x, int y, int width, int height) {
        boolean changed = width != getWidth();
        super.setBounds(x, y, width, height);
        if (changed) SwingUtilities.invokeLater(this::revalidate); // the wrapped height depends on the width
    }
}
