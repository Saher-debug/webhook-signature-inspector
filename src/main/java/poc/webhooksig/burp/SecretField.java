package poc.webhooksig.burp;

import java.util.Arrays;
import javax.swing.JPasswordField;
import javax.swing.text.AttributeSet;
import javax.swing.text.BadLocationException;
import javax.swing.text.GapContent;
import javax.swing.text.PlainDocument;
import javax.swing.text.Segment;

/** A password field whose text can be overwritten in memory. */
@SuppressWarnings("serial")
final class SecretField extends JPasswordField {
    static final int LIMIT = 4000;

    SecretField() { super(8); setDocument(new Text()); }

    /** Returns the typed characters and overwrites the field's own copy. The caller must wipe the result. */
    char[] take() {
        char[] typed = getPassword();
        wipe();
        return typed;
    }

    void wipe() {
        if (getDocument() instanceof Text t) t.overwrite();
        setDocument(new Text());
    }

    private static final class Text extends PlainDocument {
        // Large enough for the longest secret, so that growing never leaves an old copy behind.
        Text() { super(new GapContent(LIMIT + 64)); }

        @Override public void insertString(int at, String s, AttributeSet a) throws BadLocationException {
            if (s != null && getLength() + s.length() <= LIMIT) super.insertString(at, s, a);
        }

        void overwrite() {
            try {
                Segment part = new Segment();
                part.setPartialReturn(true); // gives the document's own array instead of a copy
                for (int at = 0, left = getLength(); left > 0; at += part.count, left -= part.count) {
                    getText(at, left, part);
                    Arrays.fill(part.array, part.offset, part.offset + part.count, '\0');
                }
            } catch (BadLocationException e) {
                throw new IllegalStateException("The secret field could not be cleared.");
            }
        }
    }
}
