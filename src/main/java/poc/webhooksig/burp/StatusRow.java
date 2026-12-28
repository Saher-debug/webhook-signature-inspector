package poc.webhooksig.burp;

import java.awt.BasicStroke;
import java.awt.Component;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.RenderingHints;
import javax.swing.BorderFactory;
import javax.swing.Icon;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.UIManager;

/** One independent result: a symbol, what it is about, a short answer and an explanation. */
@SuppressWarnings("serial")
final class StatusRow extends JPanel {
    private final JLabel symbol = new JLabel(), title = new JLabel(), headline = new JLabel();
    private final WrapText detail = new WrapText();
    private Wording.Tone tone = Wording.Tone.NEUTRAL;

    StatusRow(String name) {
        super(new GridBagLayout());
        setOpaque(false);
        setBorder(BorderFactory.createEmptyBorder(5, 0, 5, 0));
        for (JLabel l : new JLabel[] {symbol, title, headline}) l.putClientProperty("html.disable", Boolean.TRUE);
        title.setText(name);
        symbol.setIcon(new Badge());
        detail.setFocusable(true);
        detail.getAccessibleContext().setAccessibleName(name + " explanation");
        GridBagConstraints c = new GridBagConstraints();
        c.anchor = GridBagConstraints.FIRST_LINE_START;
        c.gridheight = 2;
        c.insets = new Insets(1, 0, 0, 9);
        add(symbol, c);
        c.gridheight = 1;
        c.gridx = 1;
        c.insets = new Insets(0, 0, 1, 8);
        add(title, c);
        c.gridx = 2;
        c.weightx = 1;
        c.fill = GridBagConstraints.HORIZONTAL;
        c.insets = new Insets(0, 0, 1, 0);
        add(headline, c);
        c.gridx = 1;
        c.gridy = 1;
        c.gridwidth = 2;
        add(detail, c);
    }

    void show(Wording.Line line) {
        tone = line.tone();
        headline.setText(line.headline());
        detail.setText(line.detail());
        getAccessibleContext().setAccessibleName(title.getText() + ": " + line.headline());
        repaint();
    }

    String headline() { return headline.getText(); }
    String detail() { return detail.getText(); }

    void restyle() {
        Font base = UIManager.getFont("Label.font");
        if (base == null) base = title.getFont();
        title.setFont(base);
        headline.setFont(base.deriveFont(Font.BOLD));
        detail.setFont(base);
        title.setForeground(UIManager.getColor("Label.foreground"));
        headline.setForeground(UIManager.getColor("Label.foreground"));
        detail.setForeground(UIManager.getColor("Label.foreground"));
    }

    private final class Badge implements Icon {
        private int size() { return Math.max(16, Math.round(title.getFont().getSize2D() * 1.35f)); }
        @Override public int getIconWidth() { return size(); }
        @Override public int getIconHeight() { return size(); }

        @Override public void paintIcon(Component c, Graphics g0, int x, int y) {
            Graphics2D g = (Graphics2D) g0.create();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
            Palette p = Palette.of(StatusRow.this.getParent() == null ? StatusRow.this : StatusRow.this.getParent());
            float s = size();
            g.translate(x, y);
            g.setColor(p.tone(tone));
            g.fill(new java.awt.geom.Ellipse2D.Float(0, 0, s, s));
            g.setColor(p.symbol());
            g.setStroke(new BasicStroke(s / 9, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            java.awt.geom.Path2D.Float line = new java.awt.geom.Path2D.Float();
            switch (tone) {
                case GOOD -> { line.moveTo(.29f * s, .52f * s); line.lineTo(.44f * s, .67f * s); line.lineTo(.72f * s, .35f * s); }
                case BAD -> { line.moveTo(.34f * s, .34f * s); line.lineTo(.66f * s, .66f * s); line.moveTo(.66f * s, .34f * s); line.lineTo(.34f * s, .66f * s); }
                case WARN -> { line.moveTo(.5f * s, .25f * s); line.lineTo(.5f * s, .55f * s); line.moveTo(.5f * s, .74f * s); line.lineTo(.5f * s, .745f * s); }
                case NEUTRAL -> { line.moveTo(.31f * s, .5f * s); line.lineTo(.69f * s, .5f * s); }
            }
            g.draw(line);
            g.dispose();
        }
    }
}
