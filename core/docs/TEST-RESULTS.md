# Test results

28 December 2026. Synthetic data only. Full logs: `results/java17.txt` and `results/java21.txt`.

## Summary

| Check | Java 17 | Java 21 |
|---|---|---|
| Builds with warnings treated as errors | Pass | Pass |
| Tests | 46 of 46 | 46 of 46 |
| Deliberate bugs caught by the intended test | 12 of 12 | 12 of 12 |
| No plain secret in memory after close | Pass | Pass |
| Runs classes compiled by the other version | Pass | Pass |

The two logs are identical apart from the version line. A second run with networking disabled gave the same logs. Rebuilding the fixtures from the pinned libraries gave byte-for-byte identical files.

Versions used: OpenJDK 17.0.21.1 and 21.0.13.1, Python 3.13.18, Node 22.24.0, on Linux x64.

## The 8,500 cases

Each case has two expected answers. "By library" means the provider's or project's own library gave it. The rest follow from how the case was built, which is weaker evidence.

| Format | Cases | Signature, by library | Acceptance, by library | Wrong |
|---|---|---|---|---|
| Stripe | 2,159 | 1,151 | 1,151 | 0 |
| GitHub | 944 | 498 | 498 | 0 |
| Slack | 1,889 | 1,008 | 1,008 | 0 |
| Shopify | 944 | 382 | 503 | 0 |
| Standard Webhooks | 2,564 | 2,564 | 2,564 | 0 |
| **Total** | **8,500** | **5,603** | **5,724** | **0** |

The requests and expected signature answers are the same as in the first version. The library count for signatures fell from 5,683 to 5,603 because 80 Shopify answers had been credited to the library incorrectly. See `SHOPIFY-RECLASSIFICATION.md`.

Published examples from GitHub, Slack and Standard Webhooks also verify. None was found for Stripe or Shopify.

## Shopify's JSON-object rule

4,704 extra bodies, all correctly signed, were judged by Shopify's library. The verifier agreed on every one. Of these, 2,732 start with `{` but are rejected, so checking only the first character would have been wrong each time.

## Deliberate bugs

`tools/Validate.java` applies each change to a copy of the source, confirms it still compiles, and requires a specific test to fail.

| ID | Bug |
|---|---|
| M1 | Body starts one byte late |
| M2 | Time limit off by one |
| M3 | Only the first signature is tried |
| M4 | Slack timestamp left out |
| M5 | webhook-id left out |
| M6 | Secret put in an error message |
| M7 | Every mismatch blamed on the secret |
| M8 | Cause claimed without proof |
| M9 | Shopify rule checks only the first character |
| M10 | Text after the JSON object is ignored |
| M11 | Secret not overwritten on close |
| M12 | Non-standard signature text accepted |

M1 to M8 are the eight from the first review. M9 to M12 cover the new code.

## Reference libraries

| Library | Version |
|---|---|
| stripe (Python) | 17.2.0 |
| slack_sdk (Python) | 3.53.0 |
| standardwebhooks (Python) | 1.4.2 |
| @octokit/webhooks-methods (Node) | 6.0.0 |
| @shopify/shopify-api (Node) | 15.2.0 |

Their own dependencies are pinned too, with hashes, in `reference/requirements.lock` and `reference/package-lock.json`.

## Limits

- Nothing has been tested inside Burp.
- Only Linux was tested. `tools/Validate.java` is written to work on Windows and macOS.
- Only Java 17 and 21 were tested.
- The JSON comparison uses valid UTF-8, because the library takes text. Invalid UTF-8 is covered by our own tests.
- Freshness uses a five-minute limit in both directions. Stripe's Python library does not reject future timestamps, and Standard Webhooks sets no exact limit.
- The tests cannot prove that no bug exists.
