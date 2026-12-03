/* Cloudflare Pages Function: POST /api/feedback
   Saves feedback from signed-in pilot users (Cloudflare Access) as an issue in a PRIVATE GitHub repository.
   Environment variables (Cloudflare → Pages project → Settings → Variables):
     GITHUB_TOKEN   (secret) – fine-grained token with "Issues: Read and write" on the feedback repo only
     FEEDBACK_REPO  (text)   – e.g. "Mohis-MD/kompass-feedback" (private repository)
     ACCESS_TEAM, ACCESS_AUD – same as for /api/key                                                     */
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store" } });
const b64u = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), c => c.charCodeAt(0));
const dec = s => JSON.parse(new TextDecoder().decode(b64u(s)));
let CERTS = null, CERTS_AT = 0;
async function accessUser(request, env) {
  const jwt = request.headers.get("Cf-Access-Jwt-Assertion"); if (!jwt || !env.ACCESS_TEAM || !env.ACCESS_AUD) return null;
  const [h, p, sig] = jwt.split("."); if (!h || !p || !sig) return null;
  const head = dec(h), body = dec(p), iss = `https://${env.ACCESS_TEAM}.cloudflareaccess.com`, now = Math.floor(Date.now() / 1000);
  if (body.iss !== iss || !(Array.isArray(body.aud) ? body.aud : [body.aud]).some(a => String(env.ACCESS_AUD).split(",").map(x => x.trim()).includes(a)) || !body.exp || body.exp < now) return null;
  if (!CERTS || Date.now() - CERTS_AT > 3600e3) { CERTS = (await (await fetch(`${iss}/cdn-cgi/access/certs`)).json()).keys; CERTS_AT = Date.now(); }
  const jwk = CERTS.find(k => k.kid === head.kid); if (!jwk) return null;
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  return (await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64u(sig), new TextEncoder().encode(h + "." + p))) ? body : null;
}
const TYPES = { fel: "Fel i innehållet", tek: "Tekniskt problem", saknas: "Något saknas", forslag: "Förslag", berom: "Beröm" };
const ROLES = { spec: "Specialiserande läkare", specialist: "Specialist", lak: "Annan läkare", ssk: "Sjukskötare", annan: "Annan" };
const clean = (s, n) => String(s || "").replace(/[\u0000-\u0008\u000B-\u001F]/g, "").slice(0, n).trim();
const HETU = /\b(0[1-9]|[12]\d|3[01])(0[1-9]|1[0-2])\d{2}[-+A-FUVWXY]\d{3}[0-9A-Y]\b/i;   // Finnish personal identity code
export async function onRequestPost({ request, env }) {
  try {
    const user = await accessUser(request, env);
    if (!user) return J({ ok: false, error: "auth" }, 401);
    if (!env.GITHUB_TOKEN || !env.FEEDBACK_REPO) return J({ ok: false, error: "config" }, 503);
    const len = +request.headers.get("content-length") || 0; if (len > 12000) return J({ ok: false, error: "size" }, 413);
    const d = await request.json();
    if (d.website) return J({ ok: true });                                   // honeypot – silently ignore bots
    const msg = clean(d.message, 3000), page = clean(d.page, 120), ver = clean(d.version, 20);
    const type = TYPES[d.type] ? d.type : "forslag", role = ROLES[d.role] || "–";
    if (msg.length < 3) return J({ ok: false, error: "empty" }, 400);
    if (HETU.test(msg)) return J({ ok: false, error: "hetu" }, 422);
    const contact = d.contact ? (user.email || "") : "";
    const title = `[${TYPES[type]}] ${page || "–"}: ${msg.replace(/\s+/g, " ").slice(0, 60)}${msg.length > 60 ? "…" : ""}`;
    const body = [`**Typ:** ${TYPES[type]}`, `**Sida:** \`${page || "–"}\``, `**Roll:** ${role}`, `**Version:** ${ver || "–"}`, `**Språk:** ${d.lang === "fi" ? "suomi" : "svenska"}`,
      `**Kontakt:** ${contact ? contact : "nej / ei"}`, "", "---", "", msg.replace(/@/g, "@​")].join("\n");
    const r = await fetch(`https://api.github.com/repos/${env.FEEDBACK_REPO}/issues`, { method: "POST",
      headers: { "authorization": `Bearer ${env.GITHUB_TOKEN}`, "accept": "application/vnd.github+json", "x-github-api-version": "2022-11-28", "user-agent": "kompass-feedback", "content-type": "application/json" },
      body: JSON.stringify({ title, body, labels: ["feedback", type] }) });
    if (!r.ok) return J({ ok: false, error: "github", status: r.status }, 502);
    const issue = await r.json();
    return J({ ok: true, id: issue.number });
  } catch (e) { return J({ ok: false, error: "server" }, 500); }
}
