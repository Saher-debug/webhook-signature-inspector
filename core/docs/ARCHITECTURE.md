# Architecture

## Goals

1. Verify the exact bytes received.
2. Never present an assumption as a finding.
3. Do no input or output, so that nothing can be sent, stored or logged.
4. Have no dependencies outside the JDK.

## Data flow

    raw request bytes ──> RequestBytes ──> Verifier ──> Report
                          headers + body     ^   │
    typed secret ───────> Secret ────────────┘   ├── HmacKey ──> JDK HMAC-SHA256
    current time ────────────────────────────────┘
                                                 └── JsonObjectCheck (Shopify only)

The caller supplies the time, so results are repeatable and tests need no clock.

## Components

| Class | Responsibility |
|---|---|
| `RequestBytes` | Splits a request at the first blank line. The body is the exact byte range after it. Limit: 16 MiB. |
| `Secret` | Holds the typed secret as bytes until closed. |
| `HmacKey` | A key for one calculation that can be overwritten afterwards. |
| `Verifier` | Reads each format, compares signatures, judges freshness and looks for proven causes. |
| `JsonObjectCheck` | Decides whether bytes are one JSON object starting with `{`. |
| `Format`, `Report` | The five formats and the immutable result. |

`Secret`, `RequestBytes`, `Verifier`, `Format` and `Report` are public. The rest is internal.

## Verification steps

1. Refuse an empty secret or a body that still has chunked framing.
2. Read the format's headers. Missing, repeated or malformed ones give `NOT_CHECKED`.
3. Build the signed bytes: the format's prefix, then the untouched body.
4. Calculate HMAC-SHA256 and compare it with every offered signature in constant time.
5. On a mismatch, try a fixed list of single changes. Report one only if it makes the received signature match.
6. Judge freshness separately, and say whether a valid signature covers the timestamp.

## Decisions

**Separate results instead of one pass or fail.** An old message can have a valid signature, and a forged one can have a current timestamp. Shopify's body rule is separate for the same reason.

**`NOT_CHECKED` is not `INVALID`.** It means no comparison was possible. It never counts as a pass.

**A mismatch is unexplained by default.** A wrong secret, a changed body and a changed signed header all produce the same mismatch. The changes tried are: a final newline removed or added, line endings converted, a byte order mark removed, whitespace around the secret removed, and a Standard Webhooks secret used without decoding.

**Its own JSON check.** The JDK has no JSON parser, and adding a library for a yes-or-no answer is not justified. The check follows RFC 8259, builds no objects and uses no recursion, so deeply nested input cannot crash it. It was compared with Shopify's library on 4,704 bodies.

**Strict signature text.** Hex must be lowercase and Base64 must be in its one standard form. The official libraries compare text exactly, so other spellings fail there too.

## Not built yet: the Burp layer

This is a plan. None of it exists or has been tested.

- A read-only request tab would pass Burp's message bytes to this core.
- Verification would run on a background thread, with errors sent to Burp's error log.
- The tab would hold the secret only while in use and clear it on unload.
- The first check would be whether Burp preserves body bytes in Proxy, Repeater and saved projects.
