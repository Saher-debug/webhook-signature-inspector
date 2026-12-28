package poc.webhooksig.burp;

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static java.nio.charset.StandardCharsets.UTF_8;

import java.util.Base64;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import poc.webhooksig.Format;

/** Synthetic, correctly signed requests for tests. */
final class Samples {
    static final String ID = "msg_synthetic_0001";

    static String secret(Format f) {
        return switch (f) {
            case STRIPE -> "whsec_synthetic_stripe_secret";
            case STANDARD_WEBHOOKS -> "whsec_" + Base64.getEncoder().encodeToString("synthetic-standard-webhooks-key!".getBytes(UTF_8));
            default -> "synthetic-" + f.name().toLowerCase(java.util.Locale.ROOT) + "-secret";
        };
    }

    static byte[] body(Format f) {
        return ("{\"id\":\"evt_synthetic_" + f.ordinal() + "\",\"type\":\"order.paid\",\"amount\":1200,\"customer\":\"مرحبا\"}").getBytes(UTF_8);
    }

    static byte[] mac(byte[] key, byte[]... parts) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            for (byte[] p : parts) m.update(p);
            return m.doFinal();
        } catch (java.security.GeneralSecurityException e) { throw new IllegalStateException(e); }
    }

    static byte[] request(Format f, byte[] body, long time) {
        byte[] key = secret(f).getBytes(UTF_8);
        HexFormat hex = HexFormat.of();
        String h = switch (f) {
            case STRIPE -> "Stripe-Signature: t=" + time + ",v1=" + hex.formatHex(mac(key, (time + ".").getBytes(), body)) + "\r\n";
            case GITHUB -> "X-GitHub-Event: push\r\nX-GitHub-Delivery: 00000000-0000-4000-8000-000000000001\r\nX-Hub-Signature-256: sha256=" + hex.formatHex(mac(key, body)) + "\r\n";
            case SLACK -> "X-Slack-Request-Timestamp: " + time + "\r\nX-Slack-Signature: v0=" + hex.formatHex(mac(key, ("v0:" + time + ":").getBytes(), body)) + "\r\n";
            case SHOPIFY -> "X-Shopify-Topic: orders/create\r\nX-Shopify-Hmac-Sha256: " + Base64.getEncoder().encodeToString(mac(key, body)) + "\r\n";
            case STANDARD_WEBHOOKS -> "webhook-id: " + ID + "\r\nwebhook-timestamp: " + time + "\r\nwebhook-signature: v1,"
                    + Base64.getEncoder().encodeToString(mac(Base64.getDecoder().decode(secret(f).substring(6)), (ID + "." + time + ".").getBytes(), body)) + "\r\n";
        };
        byte[] head = ("POST /webhooks/" + f.name().toLowerCase(java.util.Locale.ROOT) + " HTTP/1.1\r\nHost: receiver.invalid\r\nContent-Type: application/json\r\nContent-Length: "
                + body.length + "\r\n" + h + "\r\n").getBytes(ISO_8859_1);
        byte[] out = java.util.Arrays.copyOf(head, head.length + body.length);
        System.arraycopy(body, 0, out, head.length, body.length);
        return out;
    }

    private Samples() {}
}
