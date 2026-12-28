package poc.webhooksig.burp;

import java.util.List;
import java.util.Locale;
import poc.webhooksig.Format;
import poc.webhooksig.Report;
import poc.webhooksig.Verifier;

/** All result text, in one place. Each result is described only from its own field. */
final class Wording {
    enum Tone { GOOD, BAD, WARN, NEUTRAL }

    record Line(Tone tone, String headline, String detail) {}

    private Wording() {}

    static String name(Format f) {
        return switch (f) {
            case STRIPE -> "Stripe";
            case GITHUB -> "GitHub";
            case SLACK -> "Slack";
            case SHOPIFY -> "Shopify";
            case STANDARD_WEBHOOKS -> "Standard Webhooks";
        };
    }

    static String header(Format f) {
        return switch (f) {
            case STRIPE -> "Stripe-Signature";
            case GITHUB -> "X-Hub-Signature-256";
            case SLACK -> "X-Slack-Signature";
            case SHOPIFY -> "X-Shopify-Hmac-Sha256";
            case STANDARD_WEBHOOKS -> "webhook-signature";
        };
    }

    static Line signature(Analysis a) {
        Report r = a.report();
        return switch (r.signature()) {
            case VALID -> new Line(Tone.GOOD, "Valid", r.detail());
            case INVALID -> new Line(Tone.BAD, "Does not match", r.detail());
            case NOT_CHECKED -> a.secretPresent() ? new Line(Tone.WARN, "Not checked", r.detail())
                    : new Line(Tone.NEUTRAL, "Not checked", "Enter the signing secret above to check this signature.");
        };
    }

    static Line freshness(Analysis a) {
        Report r = a.report();
        String limit = "The limit is " + Verifier.DEFAULT_TOLERANCE_SECONDS / 60 + " minutes, measured now. ";
        String trust = r.timestampAuthenticated() ? "A valid signature covers this time." : "No valid signature confirms this time.";
        return switch (r.freshness()) {
            case WITHIN_TOLERANCE -> new Line(r.timestampAuthenticated() ? Tone.GOOD : Tone.NEUTRAL, "Recent", age(r.ageSeconds()) + limit + trust);
            case TOO_OLD -> new Line(Tone.WARN, "Too old", age(r.ageSeconds()) + limit + trust);
            case IN_FUTURE -> new Line(Tone.WARN, "In the future", age(r.ageSeconds()) + limit + trust);
            case NO_SIGNED_TIMESTAMP -> new Line(Tone.NEUTRAL, "Unknown", name(a.format()) + " does not sign a timestamp, so age cannot be judged from the signature.");
            case UNREADABLE -> new Line(Tone.WARN, "Unreadable", "The timestamp is missing, repeated or not a plain Unix time.");
        };
    }

    static Line payload(Analysis a) {
        if (a.format() != Format.SHOPIFY)
            return new Line(Tone.NEUTRAL, "No rule", name(a.format()) + " has no payload rule that this extension checks.");
        return switch (a.report().payloadRule()) {
            case MET -> new Line(Tone.GOOD, "Meets Shopify's rule", "The body is a JSON object that starts with '{'.");
            case NOT_MET -> new Line(Tone.BAD, "Breaks Shopify's rule", "The body is not a JSON object that starts with '{'. Receivers should reject it, whatever the signature says.");
            case NOT_EVALUATED -> new Line(Tone.NEUTRAL, "Not checked", "Shopify's payload rule is checked together with the signature.");
        };
    }

    static Line body(Analysis a) {
        String hash = String.format(Locale.ENGLISH, "%,d bytes. SHA-256: %s", a.bodyBytes(), a.bodySha256());
        return a.bodyViewsDiffer()
                ? new Line(Tone.WARN, "Burp's two views differ", hash + ". Burp's separate body value is not the same as the body in the raw request, so this result may be unreliable.")
                : new Line(Tone.NEUTRAL, "As supplied by Burp", hash);
    }

    /** Observations, without the one that the payload row already shows. */
    static List<String> notes(Analysis a) {
        return a.report().observations().stream().filter(o -> !o.startsWith("The body is not a JSON object")).toList();
    }

    static String bullets(List<String> lines) { return String.join("\n", lines); }

    private static String age(Long seconds) {
        if (seconds == null) return "";
        long s = Math.abs(seconds);
        String t = s < 120 ? s + (s == 1 ? " second" : " seconds") : s < 7200 ? s / 60 + " minutes" : s < 172_800 ? s / 3600 + " hours" : String.format(Locale.ENGLISH, "%,d days", s / 86_400);
        return seconds < 0 ? t + " ahead. " : t + " old. ";
    }
}
