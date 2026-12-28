# The 41 reclassified Shopify cases

## What happened

Shopify's library checks the signature, then checks that the body is a JSON object starting with `{`. It returns the same rejection for both problems, and refuses an empty body before checking the signature.

In the first version, the fixtures treated that single answer as a verdict on the signature. Six cases with correct signatures then appeared to disagree with the verifier.

The fix relabelled **41** cases, because the rule used was "the body does not start with `{`". Six of them had valid signatures and 35 had invalid ones. The first report mentioned only the six. **That was an error in the report.**

## What this revision changes

- Every case now has two expected answers: is the signature valid, and would the provider's library accept the request?
- For all 41, Shopify's library again judges acceptance. The signature answer comes from how the case was built.
- The old rule missed **80 more** cases. Their bodies start with `{` but are not valid JSON objects, so the library's rejection did not prove anything about the signature either. All 80 have invalid signatures.
- No expected signature answer changed. Only the stated source of the answer changed.

| Shopify cases: source of the signature answer | First report, final run | This revision |
|---|---|---|
| Shopify's library | 462 | 382 |
| How the case was built | 482 | 562 |

Shopify's library judges acceptance for 503 of the 944 cases. The other 441 have bodies that are not valid UTF-8, which the library cannot take as text.

## The 41 cases

"ID" is the row in `fixtures/differential.tsv`. "Starts with" shows at most 12 bytes. The library rejects every one.

| ID | Case | Body bytes | Starts with | Signature valid |
|---|---|---|---|---|
| 5000 | valid:empty | 0 | (empty) | **yes** |
| 5001 | wrong-secret | 0 | (empty) | no |
| 5002 | signature-changed | 0 | (empty) | no |
| 5003 | body-newline-added | 1 | `\x0a` | no |
| 5004 | header-missing | 0 | (empty) | no |
| 5005 | valid:one-byte | 1 | `0` | **yes** |
| 5006 | wrong-secret | 1 | `0` | no |
| 5007 | signature-changed | 1 | `0` | no |
| 5008 | body-byte-changed | 1 | `1` | no |
| 5009 | body-truncated | 0 | (empty) | no |
| 5010 | body-newline-added | 2 | `0\x0a` | no |
| 5011 | header-missing | 1 | `0` | no |
| 5040 | valid:blank-line | 14 | `part1\x0d\x0a\x0d\x0apar` | **yes** |
| 5041 | wrong-secret | 14 | `part1\x0d\x0a\x0d\x0apar` | no |
| 5042 | signature-changed | 14 | `part1\x0d\x0a\x0d\x0apar` | no |
| 5043 | body-byte-changed | 14 | `part1\x0c\x0a\x0d\x0apar` | no |
| 5044 | body-truncated | 13 | `part1\x0d\x0a\x0d\x0apar` | no |
| 5045 | body-newline-added | 15 | `part1\x0d\x0a\x0d\x0apar` | no |
| 5046 | header-missing | 14 | `part1\x0d\x0a\x0d\x0apar` | no |
| 5047 | valid:bom | 5 | `\xef\xbb\xbf{}` | **yes** |
| 5048 | wrong-secret | 5 | `\xef\xbb\xbf{}` | no |
| 5049 | signature-changed | 5 | `\xef\xbb\xbf{}` | no |
| 5050 | body-byte-changed | 5 | `\xef\xbb\xbe{}` | no |
| 5051 | body-truncated | 4 | `\xef\xbb\xbf{` | no |
| 5052 | body-newline-added | 6 | `\xef\xbb\xbf{}\x0a` | no |
| 5053 | header-missing | 5 | `\xef\xbb\xbf{}` | no |
| 5061 | valid:form | 20 | `token=x&text` | **yes** |
| 5062 | wrong-secret | 20 | `token=x&text` | no |
| 5063 | signature-changed | 20 | `token=x&text` | no |
| 5064 | body-byte-changed | 20 | `token=x&teyt` | no |
| 5065 | body-truncated | 19 | `token=x&text` | no |
| 5066 | body-newline-added | 21 | `token=x&text` | no |
| 5067 | header-missing | 20 | `token=x&text` | no |
| 5068 | valid:nul | 3 | `a\x00b` | **yes** |
| 5069 | wrong-secret | 3 | `a\x00b` | no |
| 5070 | signature-changed | 3 | `a\x00b` | no |
| 5071 | body-byte-changed | 3 | `a\x01b` | no |
| 5072 | body-truncated | 2 | `a\x00` | no |
| 5073 | body-newline-added | 4 | `a\x00b\x0a` | no |
| 5074 | header-missing | 3 | `a\x00b` | no |
| 5779 | body-byte-changed | 58 | `z"i": 37, "v` | no |

## The 80 additional cases

| Case | Count |
|---|---|
| body-byte-changed | 17 |
| body-truncated | 63 |

All 121 are listed in `fixtures/shopify-body-rule-cases.tsv`, which `reference/generate.py` writes.
