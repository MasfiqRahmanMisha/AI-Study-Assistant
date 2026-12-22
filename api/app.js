// একটাই সার্ভারলেস ফাংশন: auth, ডকুমেন্ট, ড্যাশবোর্ড ডেটা, AI। key ও ডাটাবেস শুধু সার্ভারে থাকে।
const crypto = require("crypto");
let pool, ready;
const db = () => pool || (pool = new (require("pg").Pool)({
  connectionString: process.env.DATABASE_URL, max: 3,
  ssl: /localhost|127\.0\.0\.1/.test(process.env.DATABASE_URL || "") ? undefined : { rejectUnauthorized: false } }));
const init = () => ready || (ready = (async () => {
  for (const q of [
    "CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL, name TEXT NOT NULL, pw TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS docs(id SERIAL PRIMARY KEY, user_id INT NOT NULL, name TEXT NOT NULL, emb TEXT NOT NULL, n INT NOT NULL, chunks JSONB NOT NULL, created_at TIMESTAMPTZ DEFAULT now())",
    "CREATE TABLE IF NOT EXISTS events(id SERIAL PRIMARY KEY, user_id INT NOT NULL, kind TEXT NOT NULL, doc_id INT, score INT, total INT, created_at TIMESTAMPTZ DEFAULT now())"])
    await db().query(q);
})());

const secret = () => process.env.AUTH_SECRET || "dev-secret";
const b64 = (s) => Buffer.from(s).toString("base64url");
const mac = (s) => crypto.createHmac("sha256", secret()).update(s).digest("base64url");
const sign = (u) => { const p = b64(JSON.stringify({ u, e: Date.now() + 7 * 864e5 })); return `${p}.${mac(p)}`; };
function verify(t) {
  const [p, m] = String(t || "").split(".");
  if (!p || !m || m.length !== mac(p).length || !crypto.timingSafeEqual(Buffer.from(m), Buffer.from(mac(p)))) return null;
  const d = JSON.parse(Buffer.from(p, "base64url").toString());
  return d.e > Date.now() ? d.u : null;
}
const hashPw = (pw) => { const s = crypto.randomBytes(16).toString("hex"); return `${s}$${crypto.scryptSync(pw, s, 32).toString("hex")}`; };
const checkPw = (pw, st) => { const [s, h] = st.split("$"); return crypto.timingSafeEqual(crypto.scryptSync(pw, s, 32), Buffer.from(h, "hex")); };

const hits = new Map(), ehits = new Map();
async function gemini(prompt, system) {
  const key = process.env.GEMINI_API_KEY;
  if (!key) throw Object.assign(new Error("সার্ভারে GEMINI_API_KEY সেট করা নেই"), { code: 500 });
  const body = { contents: [{ parts: [{ text: prompt }] }] };
  if (system) body.systemInstruction = { parts: [{ text: system }] };
  const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${process.env.GEMINI_MODEL || "gemini-2.5-flash"}:generateContent`,
    { method: "POST", headers: { "Content-Type": "application/json", "x-goog-api-key": key }, body: JSON.stringify(body) });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(d.error?.message || `AI সার্ভিস ত্রুটি (${r.status})`), { code: 502 });
  const t = d.candidates?.[0]?.content?.parts?.[0]?.text;
  if (!t) throw Object.assign(new Error("AI থেকে উত্তর পাওয়া যায়নি"), { code: 502 });
  return t;
}

async function geminiEmbed(texts, kind) {
  const key = process.env.GEMINI_API_KEY;
  if (!key) throw Object.assign(new Error("সার্ভারে GEMINI_API_KEY সেট করা নেই"), { code: 500 });
  const model = process.env.GEMINI_EMBED_MODEL || "gemini-embedding-001";
  const taskType = kind === "query" ? "RETRIEVAL_QUERY" : "RETRIEVAL_DOCUMENT";
  const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${model}:batchEmbedContents`, {
    method: "POST", headers: { "Content-Type": "application/json", "x-goog-api-key": key },
    body: JSON.stringify({ requests: texts.map((t) => ({ model: `models/${model}`, content: { parts: [{ text: t }] }, taskType, outputDimensionality: 768 })) }) });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(d.error?.message || `এমবেডিং সার্ভিস ত্রুটি (${r.status})`), { code: 502 });
  if (!Array.isArray(d.embeddings) || d.embeddings.length !== texts.length) throw Object.assign(new Error("এমবেডিং ফলাফল সঠিক নয়"), { code: 502 });
  // ছোট মাপে কেটে নিলে ভেক্টর নরমালাইজড থাকে না, তাই এখানে করে দেওয়া হয়
  return d.embeddings.map((e) => { const v = e.values, n = Math.sqrt(v.reduce((s, x) => s + x * x, 0)) || 1; return v.map((x) => +(x / n).toFixed(4)); });
}

const handler = async (req, res) => {
  const send = (c, o) => res.status(c).json(o);
  const fail = (c, m) => { throw Object.assign(new Error(m), { code: c }); };
  try {
    await init();
    const [a, b] = String(req.query.route || "").split("/").filter(Boolean);
    const body = req.body || {}, q = (s, p) => db().query(s, p);

    if (a === "auth") {
      const username = String(body.username || "").toLowerCase().trim(), pw = String(body.password || "");
      if (b === "register") {
        const name = String(body.name || "").trim();
        if (!/^[a-z0-9_.@+-]{3,60}$/.test(username)) fail(422, "আইডি ৩–৬০ অক্ষরের হতে হবে (ইংরেজি অক্ষর, সংখ্যা, . _ - অথবা ইমেইল)");
        if (!name || name.length > 60) fail(422, "নাম দাও");
        if (pw.length < 6) fail(422, "পাসওয়ার্ড কমপক্ষে ৬ অক্ষরের হতে হবে");
        try {
          const r = await q("INSERT INTO users(username,name,pw) VALUES($1,$2,$3) RETURNING id", [username, name, hashPw(pw)]);
          return send(201, { token: sign(r.rows[0].id), user: { username, name } });
        } catch (e) { if (e.code === "23505") fail(409, "এই আইডি আগে থেকেই আছে"); throw e; }
      }
      if (b === "login") {
        const u = (await q("SELECT * FROM users WHERE username=$1", [username])).rows[0];
        if (!u || !checkPw(pw, u.pw)) fail(401, "আইডি বা পাসওয়ার্ড ভুল");
        return send(200, { token: sign(u.id), user: { username: u.username, name: u.name } });
      }
      fail(404, "পাওয়া যায়নি");
    }

    const uid = verify((req.headers.authorization || "").replace("Bearer ", ""));
    if (!uid) fail(401, "লগইন করা নেই");

    if (a === "me") {
      const user = (await q("SELECT username,name FROM users WHERE id=$1", [uid])).rows[0];
      if (!user) fail(401, "ইউজার পাওয়া যায়নি");
      const docs = (await q("SELECT id,name,n,emb,created_at FROM docs WHERE user_id=$1 ORDER BY id DESC", [uid])).rows;
      const asks = Number((await q("SELECT COUNT(*) c FROM events WHERE user_id=$1 AND kind='ask'", [uid])).rows[0].c);
      const sum = (await q("SELECT COALESCE(SUM(score),0) s, COALESCE(SUM(total),0) t FROM events WHERE user_id=$1 AND kind='quiz'", [uid])).rows[0];
      const recent = (await q("SELECT e.kind,e.score,e.total,e.created_at,d.name doc FROM events e LEFT JOIN docs d ON d.id=e.doc_id WHERE e.user_id=$1 ORDER BY e.id DESC LIMIT 8", [uid])).rows;
      const scores = recent.filter((e) => e.kind === "quiz").reverse().map((e) => Math.round((e.score / e.total) * 100));
      const t = Number(sum.t);
      return send(200, { user, docs, recent, scores, stats: { docs: docs.length, asks, avg: t ? Math.round((Number(sum.s) / t) * 100) : null } });
    }

    if (a === "docs") {
      if (req.method === "GET" && b) {
        const d = (await q("SELECT id,name,emb,chunks FROM docs WHERE id=$1 AND user_id=$2", [Number(b), uid])).rows[0];
        if (!d) fail(404, "ডকুমেন্ট পাওয়া যায়নি");
        return send(200, d);
      }
      if (req.method === "POST") {
        const { name, emb, chunks } = body;
        if (!name || !["hash", "gem"].includes(emb) || !Array.isArray(chunks) || !chunks.length || chunks.length > 1500) fail(422, "ডকুমেন্ট সঠিক নয়");
        const r = await q("INSERT INTO docs(user_id,name,emb,n,chunks) VALUES($1,$2,$3,$4,$5) RETURNING id", [uid, String(name).slice(0, 200), emb, chunks.length, JSON.stringify(chunks)]);
        return send(201, { id: r.rows[0].id });
      }
      if (req.method === "DELETE" && b) {
        await q("DELETE FROM events WHERE doc_id=$1 AND user_id=$2", [Number(b), uid]);
        await q("DELETE FROM docs WHERE id=$1 AND user_id=$2", [Number(b), uid]);
        return send(200, { ok: true });
      }
    }

    if (a === "events" && req.method === "POST") {
      const { kind, doc_id, score, total } = body;
      if (!["ask", "quiz"].includes(kind)) fail(422, "ইভেন্ট সঠিক নয়");
      if (kind === "quiz" && !(Number.isInteger(score) && Number.isInteger(total) && total > 0 && score >= 0 && score <= total)) fail(422, "স্কোর সঠিক নয়");
      await q("INSERT INTO events(user_id,kind,doc_id,score,total) VALUES($1,$2,$3,$4,$5)", [uid, kind, Number.isInteger(doc_id) ? doc_id : null, kind === "quiz" ? score : null, kind === "quiz" ? total : null]);
      return send(201, { ok: true });
    }

    if (a === "embed" && req.method === "POST") {
      const now = Date.now(), recent = (ehits.get(uid) || []).filter((t) => now - t < 60000);
      if (recent.length >= 40) fail(429, "অনেক বেশি অনুরোধ, এক মিনিট পরে চেষ্টা করো");
      ehits.set(uid, [...recent, now]);
      const { texts, kind } = body;
      if (!Array.isArray(texts) || !texts.length || texts.length > 50 || !texts.every((t) => typeof t === "string" && t.trim() && t.length <= 3000)) fail(422, "টেক্সট সঠিক নয়");
      return send(200, { vectors: await geminiEmbed(texts, kind === "query" ? "query" : "doc") });
    }

    if (a === "llm" && req.method === "POST") {
      const now = Date.now(), recent = (hits.get(uid) || []).filter((t) => now - t < 60000);
      if (recent.length >= 20) fail(429, "অনেক বেশি অনুরোধ, এক মিনিট পরে চেষ্টা করো");
      hits.set(uid, [...recent, now]);
      if (typeof body.prompt !== "string" || !body.prompt || body.prompt.length > 30000) fail(422, "অনুরোধ সঠিক নয় বা অনেক বড়");
      return send(200, { text: await gemini(body.prompt, typeof body.system === "string" ? body.system : "") });
    }
    fail(404, "পাওয়া যায়নি");
  } catch (e) {
    send(e.code >= 400 && e.code < 600 ? e.code : 500, { error: e.code >= 400 && e.code < 600 ? e.message : "সার্ভারে সমস্যা হয়েছে" });
  }
};
handler.setPool = (p) => { pool = p; ready = null; };
module.exports = handler;
