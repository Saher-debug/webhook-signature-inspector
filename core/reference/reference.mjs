import '@shopify/shopify-api/adapters/node';
import { shopifyApi, ApiVersion } from '@shopify/shopify-api';
import { verify } from '@octokit/webhooks-methods';
let s = ''; for await (const c of process.stdin) s += c;
const out = [];
for (const c of JSON.parse(s)) {
  const body = Buffer.from(c.body, 'base64').toString('utf8');
  if (c.fmt === 'GITHUB') { const h = c.headers['X-Hub-Signature-256']; out.push(h ? await verify(c.secret, body, h) : false); continue; }
  const api = shopifyApi({ apiKey: 'synthetic', apiSecretKey: c.secret, hostName: 'receiver.invalid', apiVersion: ApiVersion.January26 ?? Object.values(ApiVersion)[0], isEmbeddedApp: false, logger: { log: () => {} } });
  const headers = Object.fromEntries(Object.entries(c.headers).map(([k, v]) => [k.toLowerCase(), v]));
  const r = await api.webhooks.validate({ rawBody: body, rawRequest: { method: 'POST', url: '/hook', headers }, rawResponse: {} });
  out.push(r.valid);
}
console.log(JSON.stringify(out));
