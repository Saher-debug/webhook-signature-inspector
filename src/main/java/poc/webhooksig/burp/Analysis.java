package poc.webhooksig.burp;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import poc.webhooksig.Format;
import poc.webhooksig.Report;
import poc.webhooksig.RequestBytes;
import poc.webhooksig.Secret;
import poc.webhooksig.Verifier;

/**
 * Everything the tab shows for one request, calculated away from the user-interface thread.
 *
 * @param problem    set when the request could not be read; the other fields are then null
 * @param parts      signed content in order, with display text that needs no request bytes
 */
record Analysis(Format format, String problem, Report report, boolean secretPresent, List<Chip> parts,
                RequestText text, int bodyBytes, String bodySha256, boolean bodyViewsDiffer) {

    record Chip(String label, String value, boolean missing) {}

    static Analysis problem(Format format, String problem) {
        return new Analysis(format, problem, null, false, List.of(), null, 0, null, false);
    }

    /**
     * @param raw       the whole request as Burp holds it
     * @param burpBody  the body as Burp reports it separately, to detect any difference
     * @param secret    may be null
     */
    static Analysis of(Format format, byte[] raw, byte[] burpBody, Secret secret, long nowUnix) {
        RequestBytes request;
        try {
            request = RequestBytes.parse(raw);
        } catch (IllegalArgumentException e) {
            return problem(format, e.getMessage() + ".");
        }
        Report report;
        boolean present = secret != null;
        try (Secret none = new Secret(new char[0])) {
            try {
                report = Verifier.verify(request, format, present ? secret : none, nowUnix, Verifier.DEFAULT_TOLERANCE_SECONDS);
            } catch (IllegalStateException cleared) { // the user cleared the secret during the check
                present = false;
                report = Verifier.verify(request, format, none, nowUnix, Verifier.DEFAULT_TOLERANCE_SECONDS);
            }
        }
        byte[] body = request.body();
        SignedMap map = SignedMap.of(raw, format);
        List<Chip> chips = map.parts().stream().map(p -> chip(p, raw)).toList();
        return new Analysis(format, null, report, present, chips, RequestText.of(raw, map), body.length, sha256(body), !Arrays.equals(body, burpBody));
    }

    private static Chip chip(SignedMap.Part p, byte[] raw) {
        if (p.isMissing()) return new Chip(p.label(), "missing or repeated", true);
        if (p.isFixed()) return new Chip(p.label(), p.fixedText(), false);
        if (p.label().equals("raw body")) return new Chip(p.label(), String.format(Locale.ENGLISH, "%,d bytes", p.length()), false);
        StringBuilder s = new StringBuilder();
        for (int i = p.start(); i < p.end() && s.length() < 36; i++) s.append(raw[i] > 0x20 && raw[i] < 0x7F ? (char) raw[i] : '·');
        return new Chip(p.label(), p.length() > 36 ? s + "…" : s.toString(), false);
    }

    private static String sha256(byte[] b) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b)); }
        catch (GeneralSecurityException e) { throw new IllegalStateException("SHA-256 is not available."); }
    }
}
