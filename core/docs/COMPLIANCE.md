# Verification scope

The library checks a supplied message against a supplied key. It does not establish that a receiver accepted an event, that an event is unique, or that the sender intended an action.

## Interpreting results

- Signature validity refers to the supplied bytes. It cannot establish how a message changed before verification.
- Freshness is meaningful only for formats with a signed timestamp. The age of an unverified timestamp is untrusted.
- The Shopify payload result models the object requirement of the reference library. It is separate from signature validity.
- A matching alternative byte sequence explains a difference. It does not identify which component introduced it.

See [test results](TEST-RESULTS.md) for fixture coverage and [security review](SECURITY-REVIEW.md) for memory handling.
