# Review of secrets, memory cleanup and error messages

Self-review of revision 2. The independent review covered the first version, not these changes.

## Problems found and fixed

| # | Problem in the first version | Fix | Checked by |
|---|---|---|---|
| 1 | Java's standard key class kept a private copy of the key that could not be cleared. | `HmacKey` can be overwritten and is closed after use. | Memory check |
| 2 | A secret with non-English characters could leave a copy in a discarded buffer. | One buffer sized for the worst case, always wiped. | Code review |
| 3 | Invalid Unicode in a secret was silently replaced, so the wrong key would be used. | Refused with a message that does not quote it. | Test |
| 4 | Decoding a Base64 secret could leave an extra copy. | Decodes into our own buffer, always wiped. | Code review |
| 5 | The calculated signature, which could be used to forge the message, was turned into text that cannot be wiped. | Compared as bytes, then wiped. Never shown. | Code review |
| 6 | Some internal errors kept the original exception attached. | Removed. | Code review |
| 7 | An extreme time or tolerance could overflow and give a wrong freshness result. | Out-of-range values are refused. | Test |
| 8 | A second Base64 spelling of a correct signature needed care once signatures were compared as bytes. | Only the standard form is accepted. | Test, mutation M12 |

## Memory measurement

`tools/HeapCheck.java` verifies 50 times with a synthetic secret, closes it, dumps the program's memory and searches for the secret. A control run confirms the search finds an open secret. Results were the same on Java 17 and 21, in three runs each:

| Copies found | First version | This revision |
|---|---|---|
| Plain secret, after close, before garbage collection | 150 | **0** |
| Plain secret, after garbage collection | 0 | 0 |
| Masked key inside Java's HMAC code, before garbage collection | 300 | **300** |
| Masked key inside Java's HMAC code, after garbage collection | 0 | 0 |

**The remaining risk:** the masked copies are the key combined with a fixed public value, so anyone who can read this program's memory could recover the key from them. They belong to Java's own HMAC code, and its public interface offers no way to clear them.

Also outside our control: garbage collection can move data and leave old bytes behind, and the operating system can write memory to disk. The check covers the Java heap only. Nobody should treat this as protection against someone who can already read the process's memory.

## Error messages and results

Tests place marker text in the secret, headers and body, then check that no result or error repeats it. This covers all five formats and the malformed-input paths.

Results do contain a few derived facts:

- the length of a decoded Standard Webhooks secret, if it is outside 24 to 64 bytes;
- that a secret verifies once surrounding whitespace is removed, or without Base64 decoding;
- body and `Content-Length` sizes, and the message's age.

## Untrusted input

| Risk | Handling |
|---|---|
| Very large request | Refused above 16 MiB. |
| Deeply nested JSON | No recursion. Tested with two million levels. |
| Repeated or conflicting headers | Reported as ambiguous. |
| Timing differences | Signatures are compared with the JDK's constant-time method. |
| Malformed input | 100,000 random requests caused no crash and no false `VALID`. |

The verifier's compiled code uses no JDK classes for files, networking, logging, the console or starting processes. `tools/Validate.java` checks this on every run.

## For the future Burp layer

- Read the secret with a password field, and clear that field too.
- Never save the secret in Burp's project or preferences.
- Show results as plain text, never as HTML.
