# Webhook Signature Inspector: verification core

Checks webhook signatures offline and explains the result without guessing.

This module contains the verification library and its standalone tests. The interface lives in the [parent project](../README.md).

## What it does

Given a raw HTTP request, a signing secret and the current time, it reports separately:

- **Signature:** `VALID`, `INVALID` or `NOT_CHECKED`, with the reason.
- **Freshness:** whether the timestamp is within the limit, and whether a valid signature covers it.
- **Shopify's body rule:** whether the body is a JSON object starting with `{`.
- **Evidence:** a cause for a mismatch, only when a second calculation proves it.

| Format | Header | What is signed | Signed timestamp |
|---|---|---|---|
| Stripe | `Stripe-Signature` (v1) | timestamp, body | Yes |
| GitHub | `X-Hub-Signature-256` | body | No |
| Slack | `X-Slack-Signature` (v0) | version, timestamp, body | Yes |
| Shopify | `X-Shopify-Hmac-Sha256` | body | No |
| Standard Webhooks | `webhook-signature` (v1) | ID, timestamp, body | Yes |

It is read-only. It sends nothing, writes no files, keeps no logs and cannot create signatures through its public interface.

## Validate it

For standalone tests, first extract `fixtures/differential.zip` into `fixtures/` if the root Gradle build has not already done so.

You need a JDK, version 17 or later. This works on Windows, macOS and Linux, with no network:

    java tools/Validate.java

Use `test` or `mutation` at the end to run only that part. On Linux or macOS, this runs everything on both Java versions:

    ./validate-all.sh /path/to/jdk-17 /path/to/jdk-21

Add `--reference` to also rebuild the fixtures from the providers' own libraries and confirm they are identical. That step needs Python 3, Node and a network connection to install packages. Every package version is pinned with its hash.

## Use it

```java
char[] typed = readSecretFromUser();
try (Secret secret = new Secret(typed)) {   // also wipes "typed"
    RequestBytes request = RequestBytes.parse(rawRequestBytes);
    Report report = Verifier.verify(request, Format.SLACK, secret,
            System.currentTimeMillis() / 1000, Verifier.DEFAULT_TOLERANCE_SECONDS);
    System.out.println(report.signature() + " / " + report.freshness());
}
```

## Main limits

- Not tested in Burp. If Burp changes the body bytes, correct signatures will fail.
- Public-key signatures, Shopify's newer Events header, Svix header names, GitHub's old SHA-1 header and chunked bodies are not supported. They are reported as `NOT_CHECKED`, never as valid.
- Java can keep masked copies of a key until garbage collection.

## Documents

| File | Contents |
|---|---|
| `docs/ARCHITECTURE.md` | Design, data flow and reasons for key decisions |
| `docs/TEST-RESULTS.md` | Results, how to reproduce them, and limits |
| `docs/SECURITY-REVIEW.md` | Secrets, memory cleanup and error messages |
| `docs/SHOPIFY-RECLASSIFICATION.md` | All 41 reclassified cases, and 80 more found since |
| `docs/COMPLIANCE.md` | Verification scope and limits |
| `results/` | Full logs from Java 17 and Java 21 |

## Licence

Apache License 2.0. See [LICENSE](../LICENSE).
