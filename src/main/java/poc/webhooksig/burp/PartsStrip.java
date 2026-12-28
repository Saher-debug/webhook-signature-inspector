package poc.webhooksig.burp;

import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.util.ArrayList;
import java.util.List;
import javax.accessibility.AccessibleContext;
import javax.accessibility.AccessibleRole;
import javax.swing.JComponent;
import javax.swing.SwingUtilities;

/** Draws the signed content as a row of blocks, in the order in which it is signed. */
@SuppressWarnings("serial")
final class PartsStrip extends JComponent {
    private static final int GAP = 18, PAD = 9;
    private List<Analysis.Chip> chips = List.of();
    private int laidOutWidth = -1;

    void show(List<Analysis.Chip> chips) {
        this.chips = chips;
        getAccessibleContext().setAccessibleName(describe());
        revalidate();
        repaint();
    }

    String describe() {
        return "Signed content in order: " + String.join(", then ", chips.stream().map(c -> c.label() + " " + c.value()).toList());
    }

    private Font labels() { return getFont().deriveFont(getFont().getSize2D() * .85f); }

    private List<Rectangle> layout(int width) {
        FontMetrics small = getFontMetrics(labels()), normal = getFontMetrics(getFont());
        int x = 0, y = 0, h = small.getHeight() + normal.getHeight() + 9;
        List<Rectangle> out = new ArrayList<>();
        for (Analysis.Chip c : chips) {
            int w = Math.max(small.stringWidth(c.label()), normal.stringWidth(c.value())) + 2 * PAD;
            if (x > 0 && x + w > width) { x = 0; y += h + 8; }
            out.add(new Rectangle(x, y, w, h));
            x += w + GAP;
        }
        return out;
    }

    @Override public Dimension getPreferredSize() {
        int width = getWidth() > 0 ? getWidth() : 600;
        List<Rectangle> r = layout(width);
        return new Dimension(100, r.isEmpty() ? 0 : r.get(r.size() - 1).y + r.get(r.size() - 1).height + 1);
    }

    @Override public Dimension getMinimumSize() { return getPreferredSize(); }

    @Override public void setBounds(int x, int y, int w, int h) {
        super.setBounds(x, y, w, h);
        if (w != laidOutWidth) { laidOutWidth = w; SwingUtilities.invokeLater(this::revalidate); }
    }

    @Override protected void paintComponent(Graphics g0) {
        Graphics2D g = (Graphics2D) g0.create();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        Object hints = java.awt.Toolkit.getDefaultToolkit().getDesktopProperty("awt.font.desktophints");
        if (hints instanceof java.util.Map<?, ?> m) g.addRenderingHints(m);
        else g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        Palette p = Palette.of(getParent());
        FontMetrics small = getFontMetrics(labels()), normal = getFontMetrics(getFont());
        List<Rectangle> r = layout(getWidth());
        for (int i = 0; i < r.size(); i++) {
            Analysis.Chip c = chips.get(i);
            Rectangle b = r.get(i);
            if (!c.missing()) { g.setColor(p.signed()); g.fillRoundRect(b.x, b.y, b.width, b.height, 8, 8); }
            else { g.setColor(p.tone(Wording.Tone.WARN)); g.drawRoundRect(b.x, b.y, b.width - 1, b.height - 1, 8, 8); }
            g.setColor(getForeground());
            g.setFont(labels());
            g.drawString(c.label(), b.x + PAD, b.y + 4 + small.getAscent());
            g.setFont(getFont());
            g.drawString(c.value(), b.x + PAD, b.y + 4 + small.getHeight() + normal.getAscent());
            if (i + 1 < r.size() && r.get(i + 1).y == b.y) {
                g.setColor(p.tone(Wording.Tone.NEUTRAL));
                g.drawString("+", b.x + b.width + (GAP - normal.charWidth('+')) / 2, b.y + b.height / 2 + normal.getAscent() / 2 - 1);
            }
        }
        g.dispose();
    }

    @Override public AccessibleContext getAccessibleContext() {
        if (accessibleContext == null) accessibleContext = new AccessibleJComponent() {
            @Override public AccessibleRole getAccessibleRole() { return AccessibleRole.LABEL; }
        };
        return accessibleContext;
    }
}
