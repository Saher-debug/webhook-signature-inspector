package poc.webhooksig;

/** The five supported formats. All use HMAC-SHA256. */
public enum Format { STRIPE, GITHUB, SLACK, SHOPIFY, STANDARD_WEBHOOKS }
