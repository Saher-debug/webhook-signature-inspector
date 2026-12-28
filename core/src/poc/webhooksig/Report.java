package poc.webhooksig;

import java.util.List;

/**
 * Signature validity and timestamp freshness are separate fields and never merged.
 *
 * @param timestampAuthenticated true only if the signature is VALID and covers the timestamp
 * @param payloadRule   Shopify's JSON-object rule, which is separate from the signature
 * @param signedParts   what this format signs, in order
 * @param observations  facts read from the request; not presented as causes
 * @param evidence      only entries proven by a second, matching HMAC computation
 */
public record Report(Format format, Signature signature, String detail,
                     Freshness freshness, Long ageSeconds, boolean timestampAuthenticated,
                     PayloadRule payloadRule,
                     List<String> signedParts, List<String> observations, List<String> evidence) {

    /** NOT_CHECKED means no comparison was possible; it is not a pass. */
    public enum Signature { VALID, INVALID, NOT_CHECKED }

    /** NO_SIGNED_TIMESTAMP: the format gives no signed time, so freshness cannot be judged. */
    public enum Freshness { WITHIN_TOLERANCE, TOO_OLD, IN_FUTURE, NO_SIGNED_TIMESTAMP, UNREADABLE }

    /**
     * Shopify tells receivers to reject a body that does not start with '{' or is not a JSON object,
     * even if its signature is valid. NOT_EVALUATED: another format, or no signature could be checked.
     */
    public enum PayloadRule { NOT_EVALUATED, MET, NOT_MET }
}
