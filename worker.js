const PID = "inadnout-f3368";
const API_KEY = "AIzaSyCuiPTtkgotBp90q_AEklmjvf8zXk5rSLk";
const ALLOWED = ["uaiHrTRKmBXT5Rpnv1xCLI2FyL93", "rzC8lmwUiFgZFLf29VXUPZlc76i2", "kgzSKOeERQaPCkbd65QrhtG10bE2"];
const CORS = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "Authorization, Content-Type", "Access-Control-Allow-Methods": "POST, OPTIONS" };
const reply = (body, status = 200) => new Response(body, { status, headers: CORS });
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const enc = (obj) => b64u(new TextEncoder().encode(JSON.stringify(obj)));

async function accessToken(sa) {
  const now = Math.floor(Date.now() / 1000);
  const data = enc({ alg: "RS256", typ: "JWT" }) + "." + enc({ iss: sa.client_email, scope: "https://www.googleapis.com/auth/firebase.messaging", aud: "https://oauth2.googleapis.com/token", iat: now, exp: now + 3600 });
  const der = Uint8Array.from(atob(sa.private_key.replace(/-----[^-]+-----|\s/g, "")), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(data));
  const res = await fetch("https://oauth2.googleapis.com/token", { method: "POST", body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: data + "." + b64u(sig) }) });
  return (await res.json()).access_token;
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return reply(null, 204);
    if (request.method !== "POST") return reply("ok");
    const idToken = (request.headers.get("Authorization") || "").replace("Bearer ", "");
    const who = await (await fetch("https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=" + API_KEY, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ idToken }) })).json();
    if (!ALLOWED.includes(who.users?.[0]?.localId)) return reply("unauthorized", 401);
    const { text, from } = await request.json();
    const list = await (await fetch(`https://firestore.googleapis.com/v1/projects/${PID}/databases/(default)/documents/tokens?pageSize=100`, { headers: { Authorization: "Bearer " + idToken } })).json();
    const tokens = (list.documents || []).map((d) => d.fields?.token?.stringValue).filter((t) => t && t !== from).slice(0, 40);
    const auth = "Bearer " + (await accessToken(JSON.parse(env.SERVICE_ACCOUNT)));
    const results = await Promise.all(tokens.map((token) => fetch(`https://fcm.googleapis.com/v1/projects/${PID}/messages:send`, { method: "POST", headers: { Authorization: auth, "Content-Type": "application/json" }, body: JSON.stringify({ message: { token, notification: { title: "قائمقامية قضاء السماوة", body: String(text).slice(0, 300) }, android: { priority: "HIGH" } } }) })));
    return reply(`sent ${results.filter((r) => r.ok).length}/${tokens.length}`);
  },
};
