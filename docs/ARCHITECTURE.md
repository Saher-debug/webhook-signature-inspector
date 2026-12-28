# Architecture

## Layers

    Burp ──> WebhookSignatureExtension ──> SignatureEditor (one per message pane)
                      │                         │         │
                 SecretStore ───────────────────┤         └──> InspectorPanel (Swing only)
                                             Worker
                                                └──> Analysis ──> core: RequestBytes, Verifier, Report
                                                         └──────> SignedMap, RequestText

Only `WebhookSignatureExtension`, `SignatureEditor` and `Worker` know about Burp. The core in `core/` is unchanged, and the UI uses only its public classes.

| Class | Responsibility |
|---|---|
| `WebhookSignatureExtension` | Registers the tab, tracks open tabs weakly, and cleans up on unload |
| `SignatureEditor` | Connects one Burp message pane to one panel |
| `Worker` | Two background threads that stop when idle |
| `Analysis` | Everything shown for one request, calculated in the background |
| `SignedMap` | Finds the signed bytes inside the raw request |
| `RequestText` | Turns the request into safe, highlighted text |
| `SecretStore`, `SecretField` | Keep and wipe secrets |
| `InspectorPanel`, `StatusRow`, `PartsStrip` | The interface |
| `Wording` | All result text |

## Decisions

**The highlighting is separate from the verdict, and checked against it.** The core does not report positions, so `SignedMap` finds them. Tests change every byte of sample requests and confirm that marked bytes break the signature and unrelated ones do not. For all 3,245 valid fixtures, the displayed parts must also reproduce the received signature.

**No scanner check.** It would need Burp Suite Professional and could not show the signed parts.

**One secret per format, shared by all tabs.** This avoids retyping it for every request. The cost is that you must replace it to work with two senders of the same format.

**Results never mix.** Signature, freshness and payload each come from their own field.

**Old results never appear for a new request.** The tab clears at once, and only the newest check may update it.

**Requests are treated as hostile.** Text is never read as HTML. Control characters and characters that reverse text direction are shown as codes such as `⟨202E⟩`.

**Display limit.** The first 16 KB of the body is shown. The whole body is always checked.

## Threads and memory

- Burp's interface thread only reads header names, starts checks and shows results.
- Reading message bytes, hashing and verification run in the background.
- Each tab refers only to the message that Burp last gave it.
- On unload: the tab is removed, secrets are wiped, threads stop, and every open panel is emptied.
