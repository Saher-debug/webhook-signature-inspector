"""Writes the synthetic fixtures. Run through reference/regenerate.sh, which installs pinned versions.

Each row of differential.tsv has two expected answers, and says where each came from:
  signature  is the signature itself valid?
  accepted   would the provider's own library accept the request (signature, time and body rules)?
Source "library" means the provider's own library gave the answer. "construction" means it follows
from how the case was built: valid cases are signed with Python's hmac module, others then altered.

Shopify's library checks the signature and then the body, and gives the same answer for both
failures. When the body is not a JSON object, its answer therefore says nothing about the
signature, and that signature verdict is marked "construction".

Columns: id, format, category, now, signature, source, accepted, source, secret (Base64), request (Base64)
"""
import base64, datetime as dt, hashlib, hmac, json, os, random, subprocess, sys
from slack_sdk.signature import SignatureVerifier
import stripe, stripe._webhook as sw, standardwebhooks.webhooks as std

HERE = os.path.dirname(os.path.abspath(__file__)); R = random.Random(20261227); NOW = 1798400000
b64 = lambda b: base64.b64encode(b).decode()
mac = lambda k, m: hmac.new(k, m, hashlib.sha256)
BODIES = {
 "json": b'{"id":"evt_synthetic","amount":1200}', "empty": b"", "one-byte": b"0",
 "arabic-emoji": '{"n":"\u0645\u0631\u062d\u0628\u0627 \U0001F680"}'.encode(), "spaces": b'{ "a" : 1 ,\t"b":2 }  ',
 "lf-end": b'{"a":1}\n', "crlf": b'{\r\n"a":1\r\n}\r\n', "blank-line": b"part1\r\n\r\npart2", "bom": b"\xef\xbb\xbf{}",
 "escaped": b'{"u":"\\u00e9\\/x"}', "form": b"token=x&text=a+b%20c", "nul": b"a\x00b", "all-256": bytes(range(256)),
 "bad-utf8": b"\xff\xfe\xc3\x28", "random-4k": R.randbytes(4096), "large-2m": (b'{"k":"' + b"x"*2_000_000 + b'"}')}

def request(headers, body):
    h = [("Host", "receiver.invalid"), ("Content-Type", "application/json"), ("Content-Length", str(len(body)))] + headers
    return b"POST /hook HTTP/1.1\r\n" + b"".join(f"{k}: {v}\r\n".encode("latin-1") for k, v in h) + b"\r\n" + body

def sign(fmt, secret, ts, mid, body):
    if fmt == "STRIPE": return mac(secret.encode(), f"{ts}.".encode()+body).hexdigest()
    if fmt == "SLACK": return mac(secret.encode(), f"v0:{ts}:".encode()+body).hexdigest()
    if fmt == "GITHUB": return mac(secret.encode(), body).hexdigest()
    if fmt == "SHOPIFY": return b64(mac(secret.encode(), body).digest())
    return b64(mac(base64.b64decode(secret[6:]), f"{mid}.{ts}.".encode()+body).digest())

def headers(fmt, sigs, ts, mid):
    if fmt == "STRIPE": return [("Stripe-Signature", ",".join([f"t={ts}"]+[f"v1={s}" for s in sigs]))]
    if fmt == "SLACK": return [("X-Slack-Request-Timestamp", str(ts)), ("X-Slack-Signature", "v0="+sigs[0])]
    if fmt == "GITHUB": return [("X-Hub-Signature-256", "sha256="+sigs[0])]
    if fmt == "SHOPIFY": return [("X-Shopify-Hmac-Sha256", sigs[0]), ("X-Shopify-Topic", "orders/create"),
        ("X-Shopify-Shop-Domain", "synthetic.myshopify.com"), ("X-Shopify-API-Version", "2026-10"), ("X-Shopify-Webhook-Id", "w1")]
    return [("webhook-id", mid), ("webhook-timestamp", str(ts)), ("webhook-signature", " ".join("v1,"+s for s in sigs))]

def new_secret(fmt):
    if fmt == "STANDARD_WEBHOOKS": return "whsec_"+b64(R.randbytes(32))
    return ("whsec_" if fmt == "STRIPE" else "")+R.randbytes(16).hex()

def py_library(fmt, hs, body, secret, now, check_time):
    d = {k.lower(): v for k, v in hs}
    if fmt == "STRIPE":
        class T:  time = staticmethod(lambda: now)
        sw.time = T
        try: return bool(stripe.WebhookSignature.verify_header(body.decode(), d.get("stripe-signature"), secret, 300 if check_time else None))
        except stripe.SignatureVerificationError: return False
    ts = d.get("x-slack-request-timestamp") or d.get("webhook-timestamp")
    at = now if check_time or ts is None else int(ts)
    if fmt == "SLACK":
        class C:  now = staticmethod(lambda: at)
        return SignatureVerifier(secret, C()).is_valid(body, ts, d.get("x-slack-signature"))
    class D(dt.datetime):
        @classmethod
        def now(cls, tz=None): return dt.datetime.fromtimestamp(at, tz)
    std.datetime = D
    try: std.Webhook(secret).verify(body, d, json_parse=False); return True
    except std.WebhookVerificationError: return False

def json_object(body):
    """Independent of the Java code under test. Shopify's documented rule."""
    try: text = body.decode()
    except UnicodeDecodeError: return False
    def refuse(_): raise ValueError
    try: return text.startswith("{") and isinstance(json.loads(text, parse_constant=refuse), dict)
    except ValueError: return False

rows, node = [], []
def add(fmt, cat, hs, body, secret, raw_ok, now=NOW, ts=None):
    """raw_ok: verdict of plain hmac recomputation, used only where the library cannot take the body."""
    try: body.decode(); text = True
    except UnicodeDecodeError: text = False
    row = dict(fmt=fmt, cat=cat, raw=request(hs, body), secret=secret, now=now)
    fresh = True if ts is None else (ts >= now-300 and (fmt == "STRIPE" or ts <= now+300))
    if fmt in ("GITHUB", "SHOPIFY"):
        if text and not (fmt == "GITHUB" and body == b""):
            row["node"] = len(node); node.append(dict(fmt=fmt, body=b64(body), secret=secret, headers=dict(hs)))
        else: row.update(sig=raw_ok, full=raw_ok and (fmt != "SHOPIFY" or json_object(body)), ref="construction", ref2="construction")
        row.update(built=raw_ok, body=body)
    elif text or fmt == "STANDARD_WEBHOOKS":
        row.update(sig=py_library(fmt, hs, body, secret, now, False), full=py_library(fmt, hs, body, secret, now, True), ref="library", ref2="library")
    else: row.update(sig=raw_ok, full=raw_ok and fresh, ref="construction", ref2="construction")
    rows.append(row)

def flip(s):
    i = R.randrange(len(s)-2); c = R.choice([x for x in "0123456789abcdef" if x != s[i]]); return s[:i]+c+s[i+1:]

for fmt in ["STRIPE", "GITHUB", "SLACK", "SHOPIFY", "STANDARD_WEBHOOKS"]:
    timed = fmt not in ("GITHUB", "SHOPIFY")
    for name, body in list(BODIES.items()) + [(f"random-{i}", R.randbytes(R.randrange(1, 300))) for i in range(60)] \
            + [(f"text-{i}", json.dumps({"i": i, "v": R.randbytes(20).hex()}).encode()) for i in range(60)]:
        k = new_secret(fmt); ts = NOW-R.randrange(0, 200); mid = "msg_"+R.randbytes(8).hex(); s = sign(fmt, k, ts, mid, body)
        H = lambda sigs=(s,), t=ts, m=mid: headers(fmt, list(sigs), t, m)
        T = ts if timed else None
        add(fmt, "valid:"+name.split("-")[0] if name.startswith(("random-", "text-")) else "valid:"+name, H(), body, k, True, ts=T)
        if len(body) > 1_000_000: continue
        add(fmt, "wrong-secret", H(), body, new_secret(fmt), False, ts=T)
        add(fmt, "signature-changed", H([flip(s)]), body, k, False, ts=T)
        if body:
            i = R.randrange(len(body)); add(fmt, "body-byte-changed", H(), body[:i]+bytes([body[i]^1])+body[i+1:], k, False, ts=T)
            add(fmt, "body-truncated", H(), body[:-1], k, False, ts=T)
        add(fmt, "body-newline-added", H(), body+b"\n", k, False, ts=T)
        if timed:
            add(fmt, "timestamp-changed", H(t=ts+1), body, k, False, ts=ts+1)
            for cat, t in [("old-301", NOW-301), ("old-300", NOW-300), ("future-300", NOW+300), ("future-301", NOW+301), ("old-1y", NOW-31536000)]:
                add(fmt, cat, headers(fmt, [sign(fmt, k, t, mid, body)], t, mid), body, k, True, ts=t)
        if fmt in ("STRIPE", "STANDARD_WEBHOOKS"):
            other = sign(fmt, new_secret(fmt), ts, mid, body)
            add(fmt, "rotation-match-last", H([other, s]), body, k, True, ts=T)
            add(fmt, "rotation-match-first", H([s, other]), body, k, True, ts=T)
            add(fmt, "rotation-no-match", H([other, flip(s)]), body, k, False, ts=T)
        if fmt == "STANDARD_WEBHOOKS": add(fmt, "id-changed", H(m=mid+"x"), body, k, False, ts=T)
        for drop in range(1 if not timed or fmt == "STRIPE" else len(H())):
            add(fmt, "header-missing", H()[:drop]+H()[drop+1:], body, k, False, ts=T)

def run_node(cases):
    p = subprocess.run(["node", os.path.join(HERE, "reference.mjs")], input=json.dumps(cases), text=True, capture_output=True)
    if p.returncode: sys.exit(p.stderr)
    return json.loads(p.stdout)

# A second set, only for Shopify's JSON-object rule. Every signature is correct, so a rejection can
# only come from the body rule, and Shopify's own library decides it.
HAND = ['{}', '{ }', '{}\n', '{}\r\n \t', ' {}', '\n{}', '\ufeff{}', '{}\u00a0', '{}\x0b', '{}\x00', '{', '}', '{{}}', '{}{}', '{},', '{}x', '{}//c', '{/**/}',
 '[]', '[{}]', '"{"', 'null', 'true', '0', '{"a"}', '{"a":}', '{"a":1,}', '{,"a":1}', '{"a":1,,"b":2}', '{"a":1 "b":2}', '{"a" 1}', '{a:1}', "{'a':1}", '{1:1}', '{"a":1;}',
 '{"a":{}}', '{"a":[]}', '{"a":[1,2,[3,{"b":null}]]}', '{"a":[1,]}', '{"a":[,1]}', '{"a":[1 2]}', '{"a":[}', '{"a":{]}', '{"a":[1}', '{"a":1]', '{"a":{"b":1}', '{"a":[1]]}', '{"a":1}}',
 '{"a":1,"a":2}', '{"":""}', '{"__proto__":1}', '{"a":true}', '{"a":false}', '{"a":null}', '{"a":True}', '{"a":nul}', '{"a":nulll}', '{"a":undefined}', '{"a":NaN}', '{"a":Infinity}', '{"a":-Infinity}',
 *['{"a":%s}' % n for n in "0 -0 1 -1 10 01 -01 00 0.0 0.5 .5 5. 5.e1 1e5 1E5 1e+5 1e-5 1e 1e+ 1.5e3 1e5.5 +1 - -- -a 0x1 1_0 1e999 -1e999 123456789012345678901234567890 1a 0e0 0e 1.2.3".split()],
 '{"a":"\\"}', '{"a":"\\\\"}', '{"a":"\\""}', '{"a":"\\/\\b\\f\\n\\r\\t"}', '{"a":"\\x41"}', '{"a":"\\a"}', '{"a":"\\u0041"}', '{"a":"\\u00e"}', '{"a":"\\uD83D"}', '{"a":"\\uDE80\\uD83D"}', '{"a":"\\U0041"}', '{"a":"\\u00g1"}', '{"a":"\\u 041"}', '{"a":"\\u\uff10\uff10\uff14\uff11"}',
 '{"a":"\t"}', '{"a":"\n"}', '{"a":"\x00"}', '{"a":"\x1f"}', '{"a":"\x7f"}', '{"a":"\u2028\u2029"}', '{"a":"\U0001F680 \u0645"}', '{"\\u0061":1}', '{"a\n":1}', '{"a":"unterminated}', '{"a', '{"a":"b"', '{"a":t', '{"a":-', '{"a":"\\', '{"a":"\\u12',
 '{"a":' + "[" * 3000 + "]" * 3000 + "}", '{"a":' * 3000 + "1" + "}" * 3000, '{"a":' + "[" * 3000 + "]" * 2999 + "}"]
Q = random.Random(41)
def value(d=0):
    k = Q.randrange(8 if d < 4 else 5)
    if k == 0: return Q.choice([True, False, None])
    if k == 1: return Q.choice([0, -1, 12, 3.5, -2e-7, 1e30])
    if k < 5: return "".join(Q.choice('ab"\\/\n\t{}[]:,\u0645\U0001F680 ') for _ in range(Q.randrange(6)))
    if k == 5: return [value(d+1) for _ in range(Q.randrange(4))]
    return {"k%d" % i: value(d+1) for i in range(Q.randrange(4))}
corpus = list(HAND)
for _ in range(1000):
    t = json.dumps({"r": value(), "s": value()}, ensure_ascii=Q.random() < .5, indent=Q.choice([None, 1]))
    corpus.append(t)
    for _ in range(4):
        i = Q.randrange(len(t)); op = Q.randrange(4); ch = Q.choice('{}[]":,\\ \n0123-+.eEtfnu/a\x01')
        corpus.append([t[:i]+t[i+1:], t[:i]+ch+t[i:], t[:i]+ch+t[i+1:], t[:i]][op])
corpus = [c.encode() for c in dict.fromkeys(corpus) if c]
JK = "synthetic-json-rule"
answers = run_node([dict(fmt="SHOPIFY", body=b64(c), secret=JK, headers=dict(headers("SHOPIFY", [b64(mac(JK.encode(), c).digest())], 0, ""))) for c in corpus])
with open(os.path.join(HERE, "../fixtures/shopify-json.tsv"), "w", newline="\n") as f:
    for c, a in zip(corpus, answers): f.write(f"{str(a).lower()}\t{b64(c)}\n")
print("shopify-json.tsv:", len(corpus), "bodies judged by Shopify's library;", sum(answers), "accepted;",
      sum(c[:1] == b"{" and not a for c, a in zip(corpus, answers)), "start with '{' but are rejected")

out = run_node(node); same = 0
with open(os.path.join(HERE, "../fixtures/differential.tsv"), "w", newline="\n") as f, \
     open(os.path.join(HERE, "../fixtures/shopify-body-rule-cases.tsv"), "w", newline="\n") as g:
    g.write("id\tcategory\tgroup\tbody_bytes\tbody_starts_with_hex\tsignature_valid\tlibrary_accepts\n")
    for n, r in enumerate(rows, 1):
        if "node" in r:
            lib = out[r["node"]]; r.update(sig=lib, full=lib, ref="library", ref2="library")
            if r["fmt"] == "SHOPIFY" and not json_object(r["body"]):
                assert lib is False
                r.update(sig=r["built"], ref="construction")
                group = "original-41" if r["body"][:1] != b"{" else "additional-80"
                g.write("\t".join([str(n), r["cat"], group, str(len(r["body"])), r["body"][:12].hex() or "(empty)", str(r["built"]).lower(), "false"])+"\n")
        f.write("\t".join([str(n), r["fmt"], r["cat"], str(r["now"]), str(r["sig"]).lower(), r["ref"], str(r["full"]).lower(), r["ref2"], b64(r["secret"].encode()), b64(r["raw"])])+"\n")
print("differential.tsv:", len(rows), "cases; signature verdict from a library:", sum(r["ref"] == "library" for r in rows),
      "; acceptance verdict from a library:", sum(r["ref2"] == "library" for r in rows))
