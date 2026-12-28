package poc.webhooksig.burp;

import java.awt.Dimension;
import java.awt.GridLayout;
import java.awt.font.LineBreakMeasurer;
import java.awt.font.TextAttribute;
import java.text.AttributedString;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;

/** Lay out plain Swing labels, one per line, without interpreting the message as HTML. */
@SuppressWarnings("serial")
final class LabelLines extends JPanel {
    private String text = "";

    LabelLines(String name) {
        super(new GridLayout(0, 1));
        setOpaque(false);
        setFont(UIManager.getFont("Label.font"));
        getAccessibleContext().setAccessibleName(name);
        addPropertyChangeListener("font", e -> reflow());
    }

    String getText() { return text; }

    void setText(String value) {
        if (text.equals(value)) return;
        text = value;
        getAccessibleContext().setAccessibleDescription(text);
        reflow();
    }

    @Override public Dimension getMinimumSize() {
        return new Dimension(0, getPreferredSize().height);
    }

    @Override public void setBounds(int x, int y, int width, int height) {
        boolean resized = width != getWidth();
        super.setBounds(x, y, width, height);
        if (resized) SwingUtilities.invokeLater(this::reflow);
    }

    private void reflow() {
        removeAll();
        if (!text.isEmpty()) {
            int width = getWidth() > 0 ? getWidth() : 600;
            for (String paragraph : text.split("\n", -1)) {
                if (paragraph.isEmpty()) { addLine(" "); continue; }
                AttributedString s = new AttributedString(paragraph);
                s.addAttribute(TextAttribute.FONT, getFont());
                LineBreakMeasurer lines = new LineBreakMeasurer(s.getIterator(),
                        getFontMetrics(getFont()).getFontRenderContext());
                for (int start = 0; start < paragraph.length(); ) {
                    int end = lines.nextOffset(width);
                    addLine(paragraph.substring(start, end).stripTrailing());
                    lines.setPosition(end);
                    start = end;
                }
            }
        }
        revalidate();
        repaint();
    }

    private void addLine(String line) {
        JLabel label = new JLabel();
        label.putClientProperty("html.disable", Boolean.TRUE);
        label.setFont(getFont());
        label.setText(line);
        add(label);
    }
}
