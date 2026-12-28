package poc.webhooksig.burp;

import java.awt.Color;
import java.awt.Component;

/** Colours for light and dark themes. Every meaning is also given in words or by a symbol. */
record Palette(boolean dark) {
    static Palette of(Component c) {
        Color b = c.getBackground();
        return new Palette(b != null && (b.getRed() * 299 + b.getGreen() * 587 + b.getBlue() * 114) / 1000 < 128);
    }

    Color tone(Wording.Tone t) {
        return switch (t) {
            case GOOD -> dark ? new Color(0x4CAF7A) : new Color(0x1B7F4B);
            case BAD -> dark ? new Color(0xF0716B) : new Color(0xC22F2F);
            case WARN -> dark ? new Color(0xE0A53A) : new Color(0xA86400);
            case NEUTRAL -> dark ? new Color(0x8C939C) : new Color(0x6B727B);
        };
    }

    Color symbol() { return dark ? new Color(0x1E1F22) : Color.WHITE; }
    Color signed() { return dark ? new Color(0x1E4468) : new Color(0xCFE3FA); }
    Color signature() { return dark ? new Color(0x573F10) : new Color(0xFBE3AE); }
    /** Lines that mark highlighted text, for people who cannot see the pale highlight itself. */
    Color signedLine() { return dark ? new Color(0x7DB5EA) : new Color(0x2F6FAE); }
    Color signatureLine() { return dark ? new Color(0xE0A53A) : new Color(0xA86400); }
    /** Decorative lines only. */
    Color outline() { return dark ? new Color(0x5A616A) : new Color(0xB9C0C8); }
}
