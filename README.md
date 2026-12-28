# Webhook Signature Inspector

A read-only Burp Suite extension by [Saher Zayed](https://github.com/Saher-debug). It verifies webhook signatures locally and highlights the bytes covered by each signature.

**Version 0.1.1 · Pre-release**

The inspector supports Stripe, GitHub, Slack, Shopify and Standard Webhooks. It reports signature validity, timestamp freshness and payload requirements separately. A valid signature alone cannot tell you whether an event is current or whether its payload meets the receiver’s requirements.

![Slack signature and signed request fields](docs/screenshots/valid-signature.png)

## What the results mean

For a GitHub fixture with an extra newline, the inspector showed that removing the final line feed restored the signature match. That explains the byte difference without assuming which system introduced it.

For a Shopify fixture containing a JSON array, the signature matched while the payload failed the object check. The inspector displays both outcomes.

![GitHub example with a trailing newline](docs/screenshots/proven-cause.png)

Both screenshots use synthetic examples rendered outside Burp.

## Build

Use JDK 21 for release builds. From the repository root, run `gradlew.bat build` on Windows or `./gradlew build` on Linux and macOS. The first build downloads Gradle and the Montoya API. Gradle extracts the synthetic test corpus before running the checks.

The extension is written to `build/libs/webhook-signature-inspector-0.1.1.jar`. The separate compatibility kit is for local tests.

See the [architecture](docs/ARCHITECTURE.md) and [verification core](core/README.md) for implementation details.

## Validation

- The extension loaded in Burp Suite Community Edition 2026.12.4 on Windows 11.
- All 14 synthetic request bodies arrived unchanged in the local transport check.
- The Windows build passed 46 core tests and 33 automated interface tests. The interface suite uses a simulated host.
- The Windows and Linux builds produced different JAR checksums. The comparison found matching executable instructions and differences in compiler metadata and constant-pool ordering.

Testing used synthetic data. Saved project persistence in Burp Professional remains unverified.

## Privacy

Verification runs locally. The extension keeps a signing secret in memory for the selected format until cleared or unloaded. Java may retain internal copies until garbage collection.

## License

Copyright 2026 Saher Zayed. Licensed under the [Apache License, Version 2.0](LICENSE).

This independent project has no affiliation with PortSwigger or the webhook providers.
