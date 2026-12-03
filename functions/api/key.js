/* Cloudflare Pages Function: GET /api/key
   Gives the decryption password ONLY to visitors who have passed Cloudflare Access (work-email one-time PIN).
   The password itself is never in this repository – it is read from the Cloudflare secret KOMPASS_PW.
   Required environment variables (Cloudflare dashboard → Pages project → Settings → Variables):
     KOMPASS_PW   (secret)  – the site password
     ACCESS_TEAM  (text)    – Zero Trust team name, e.g. "kompass" for kompass.cloudflareaccess.com
     ACCESS_AUD   (text)    – the Application Audience (AUD) tag of the Access application            */
const H = { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store, private", "x-robots-tag": "noindex" };
const b64u = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), c => c.charCodeAt(0));
const dec = s => JSON.parse(new TextDecoder().decode(b64u(s)));
let CERTS = null, CERTS_AT = 0;
async function verify(jwt, team, aud) {
  const [h, p, sig] = jwt.split(".");
  if (!h || !p || !sig) return false;
  const head = dec(h), body = dec(p), iss = `https://${team}.cloudflareaccess.com`;
  if (body.iss !== iss) return false;
  const okAud = String(aud).split(",").map(x => x.trim()).filter(Boolean);   // several Access apps (pages.dev + own domain) may be listed, comma-separated
  if (!(Array.isArray(body.aud) ? body.aud : [body.aud]).some(a => okAud.includes(a))) return false;
  const now = Math.floor(Date.now() / 1000);
  if (!body.exp || body.exp < now || (body.nbf && body.nbf > now + 60)) return false;
  if (!CERTS || Date.now() - CERTS_AT > 3600e3) { CERTS = (await (await fetch(`${iss}/cdn-cgi/access/certs`)).json()).keys; CERTS_AT = Date.now(); }
  const jwk = CERTS.find(k => k.kid === head.kid); if (!jwk) return false;
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  return crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64u(sig), new TextEncoder().encode(h + "." + p));
}
export async function onRequestGet({ request, env }) {
  try {
    const jwt = request.headers.get("Cf-Access-Jwt-Assertion");
    if (jwt && env.KOMPASS_PW && env.ACCESS_TEAM && env.ACCESS_AUD && await verify(jwt, env.ACCESS_TEAM, env.ACCESS_AUD))
      return new Response(env.KOMPASS_PW, { status: 200, headers: H });
  } catch (e) {}
  return new Response("", { status: 401, headers: H });
}
