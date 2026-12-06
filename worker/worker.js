const COOKIE = "cv_session";
const SESSION_SECONDS = 8 * 60 * 60;
const PBKDF2_ITERATIONS = 310000;

function corsHeaders(origin, env) {
  const allowed = env.ALLOWED_ORIGIN;
  if (!allowed || origin !== allowed) return {};
  return {
    "Access-Control-Allow-Origin": allowed,
    "Access-Control-Allow-Credentials": "true",
    "Access-Control-Allow-Methods": "GET,POST,PUT,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Vary": "Origin"
  };
}
function json(data, status, origin, env, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...corsHeaders(origin, env), ...extra }
  });
}
function b64url(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
function fromB64url(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(s + "=".repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0));
}
async function hmac(data, secret) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data)));
}
async function signSession(username, env) {
  const payload = b64url(new TextEncoder().encode(JSON.stringify({ sub: username, exp: Math.floor(Date.now()/1000) + SESSION_SECONDS })));
  return payload + "." + b64url(await hmac(payload, env.SESSION_SECRET));
}
async function validSession(request, env) {
  const raw = (request.headers.get("Cookie") || "").split(";").map(x => x.trim()).find(x => x.startsWith(COOKIE + "="))?.slice(COOKIE.length + 1);
  if (!raw) return false;
  const [payload, sig] = raw.split(".");
  if (!payload || !sig) return false;
  try {
    const expected = await hmac(payload, env.SESSION_SECRET);
    const supplied = fromB64url(sig);
    if (expected.length !== supplied.length || !await crypto.subtle.verify("HMAC",
      await crypto.subtle.importKey("raw", new TextEncoder().encode(env.SESSION_SECRET), {name:"HMAC",hash:"SHA-256"}, false, ["verify"]),
      supplied, new TextEncoder().encode(payload))) return false;
    const p = JSON.parse(new TextDecoder().decode(fromB64url(payload)));
    return p.sub === env.APP_USERNAME && p.exp > Math.floor(Date.now()/1000);
  } catch { return false; }
}
async function checkPassword(password, env) {
  const [saltHex, hashHex] = (env.PASSWORD_HASH || "").split(":");
  if (!saltHex || !hashHex) return false;
  const salt = Uint8Array.from(saltHex.match(/.{2}/g) || [], x => parseInt(x,16));
  const expected = Uint8Array.from(hashHex.match(/.{2}/g) || [], x => parseInt(x,16));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({name:"PBKDF2", salt, iterations:PBKDF2_ITERATIONS, hash:"SHA-256"}, key, expected.length*8));
  if (bits.length !== expected.length) return false;
  let diff = 0; for (let i=0;i<bits.length;i++) diff |= bits[i] ^ expected[i];
  return diff === 0;
}
function cookie(value, maxAge) {
  return `${COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=${maxAge}`;
}
async function github(path, env, options = {}) {
  const response = await fetch("https://api.github.com" + path, {
    ...options,
    headers: {
      "Accept":"application/vnd.github+json",
      "Authorization":"Bearer " + env.GITHUB_TOKEN,
      "X-GitHub-Api-Version":"2022-11-28",
      "Content-Type":"application/json",
      ...(options.headers || {})
    }
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.message || "Falha ao acessar o armazenamento privado");
  return body;
}
export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    const cors = corsHeaders(origin, env);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    if (origin !== env.ALLOWED_ORIGIN) return json({error:"Origem não autorizada"}, 403, origin, env);
    const url = new URL(request.url);
    try {
      if (url.pathname === "/api/login" && request.method === "POST") {
        const body = await request.json();
        if (body.username !== env.APP_USERNAME || typeof body.password !== "string" || body.password.length > 200 || !await checkPassword(body.password, env))
          return json({error:"Usuário ou senha inválidos"}, 401, origin, env);
        const session = await signSession(env.APP_USERNAME, env);
        return json({ok:true, username:env.APP_USERNAME}, 200, origin, env, { "Set-Cookie": cookie(session, SESSION_SECONDS) });
      }
      if (url.pathname === "/api/logout" && request.method === "POST")
        return json({ok:true}, 200, origin, env, { "Set-Cookie": cookie("", 0) });
      if (!await validSession(request, env)) return json({error:"Não autenticado"}, 401, origin, env);
      if (url.pathname === "/api/me" && request.method === "GET")
        return json({ok:true, username:env.APP_USERNAME}, 200, origin, env);
      const repo = `/repos/${env.DATA_REPO_OWNER}/${env.DATA_REPO_NAME}/contents/data/validadores.json`;
      if (url.pathname === "/api/data" && request.method === "GET") {
        const file = await github(repo, env);
        const decoded = atob(file.content.replace(/\\n/g, ""));
        const bytes = Uint8Array.from(decoded, c => c.charCodeAt(0));
        return json({records: JSON.parse(new TextDecoder().decode(bytes)).records || [], sha:file.sha}, 200, origin, env);
      }
      if (url.pathname === "/api/data" && request.method === "PUT") {
        const body = await request.json();
        if (!body || !Array.isArray(body.records) || body.records.length > 20000) return json({error:"Formato de dados inválido"}, 400, origin, env);
        const current = await github(repo, env);
        const content = btoa(String.fromCharCode(...new TextEncoder().encode(JSON.stringify({records:body.records}, null, 2))));
        const updated = await github(repo, env, {method:"PUT", body:JSON.stringify({message:"Atualização do controle de validadores", content, sha:current.sha})});
        return json({ok:true, sha:updated.content.sha}, 200, origin, env);
      }
      return json({error:"Rota não encontrada"}, 404, origin, env);
    } catch (error) {
      return json({error:error.message || "Erro interno"}, 500, origin, env);
    }
  }
};