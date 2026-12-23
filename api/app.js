// একটাই সার্ভারলেস ফাংশন: auth, ডকুমেন্ট, ড্যাশবোর্ড ডেটা, AI। key ও ডাটাবেস শুধু সার্ভারে থাকে।
const crypto = require("crypto");
let pool, ready;
const db = () => pool || (pool = new (require("pg").Pool)({
  connectionString: process.env.DATABASE_URL, max: 3,
  ssl: /localhost|127\.0\.0\.1/.test(process.env.DATABASE_URL || "") ? undefined : { rejectUnauthorized: false } }));
const init = () => ready || (ready = (async () => {
  for (const q of [
    "CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL, name TEXT NOT NULL, pw TEXT NOT NULL, verified BOOLEAN NOT NULL DEFAULT TRUE)",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS verified BOOLEAN NOT NULL DEFAULT TRUE",
    "CREATE TABLE IF NOT EXISTS codes(id SERIAL PRIMARY KEY, email TEXT NOT NULL, purpose TEXT NOT NULL, hash TEXT NOT NULL, expires_at TIMESTAMPTZ NOT NULL, attempts INT NOT NULL DEFAULT 0, used BOOLEAN NOT NULL DEFAULT FALSE, created_at TIMESTAMPTZ DEFAULT now())",
    "CREATE TABLE IF NOT EXISTS docs(id SERIAL PRIMARY KEY, user_id INT NOT NULL, name TEXT NOT NULL, emb TEXT NOT NULL, n INT NOT NULL, chunks JSONB NOT NULL, created_at TIMESTAMPTZ DEFAULT now())",
    "CREATE TABLE IF NOT EXISTS chats(id SERIAL PRIMARY KEY, user_id INT NOT NULL, doc_id INT NOT NULL, title TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT now(), updated_at TIMESTAMPTZ DEFAULT now())",
    "CREATE TABLE IF NOT EXISTS messages(id SERIAL PRIMARY KEY, chat_id INT NOT NULL, role TEXT NOT NULL, content TEXT NOT NULL, sources JSONB, created_at TIMESTAMPTZ DEFAULT now())",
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
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const codeHash = (email, purpose, code) => crypto.createHmac("sha256", secret()).update(`${email}|${purpose}|${code}`).digest("hex");
const err = (code, msg, extra) => Object.assign(new Error(msg), { code, extra });

async function sendMail(to, subject, text) {
  const key = process.env.BREVO_API_KEY, from = process.env.MAIL_FROM;
  if (!key || !from) throw err(503, "ইমেইল পাঠানোর সেটআপ করা নেই (সার্ভারে BREVO_API_KEY ও MAIL_FROM লাগবে)");
  const r = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST", headers: { "api-key": key, "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({ sender: { name: process.env.MAIL_FROM_NAME || "Bangla AI Study Assistant", email: from }, to: [{ email: to }], subject, textContent: text }) });
  if (!r.ok) { const d = await r.json().catch(() => ({})); throw err(502, "ইমেইল পাঠানো যায়নি" + (d.message ? ": " + d.message : "")); }
}
// কোড পাঠানো: ৬০ সেকেন্ডে একবার, ঘণ্টায় সর্বোচ্চ ৫টি; কোড ডাটাবেসে শুধু হ্যাশ করে থাকে
async function sendCode(email, purpose) {
  const now = Date.now(), q = (s, p) => db().query(s, p);
  const last = (await q("SELECT created_at FROM codes WHERE email=$1 ORDER BY id DESC LIMIT 1", [email])).rows[0];
  if (last && now - new Date(last.created_at).getTime() < 60000) throw err(429, "একটু পরে আবার চেষ্টা করো (প্রতি ৬০ সেকেন্ডে একবার কোড পাঠানো যায়)");
  if (Number((await q("SELECT COUNT(*) c FROM codes WHERE email=$1 AND created_at > $2", [email, new Date(now - 3600e3)])).rows[0].c) >= 5) throw err(429, "এক ঘণ্টায় সর্বোচ্চ ৫টি কোড পাঠানো যায়, পরে চেষ্টা করো");
  const code = String(crypto.randomInt(0, 1e6)).padStart(6, "0");
  await sendMail(email, purpose === "verify" ? "ইমেইল যাচাইয়ের কোড" : "পাসওয়ার্ড রিসেটের কোড",
    `তোমার কোড: ${code}\n\nএই কোড ১৫ মিনিট পর্যন্ত কাজ করবে। তুমি এটা চাওনি মনে হলে এই ইমেইল উপেক্ষা করো, কেউ তোমার পাসওয়ার্ড জানতে পারবে না।`);
  await q("INSERT INTO codes(email,purpose,hash,expires_at) VALUES($1,$2,$3,$4)", [email, purpose, codeHash(email, purpose, code), new Date(now + 15 * 60e3)]);
}
async function useCode(email, purpose, code) {
  const q = (s, p) => db().query(s, p), bad = () => { throw err(422, "কোড ভুল বা মেয়াদ শেষ"); };
  const row = (await q("SELECT * FROM codes WHERE email=$1 AND purpose=$2 AND used=FALSE ORDER BY id DESC LIMIT 1", [email, purpose])).rows[0];
  if (!row || new Date(row.expires_at) < new Date() || row.attempts >= 5) bad();
  const ok = /^\d{6}$/.test(String(code || "")) && crypto.timingSafeEqual(Buffer.from(codeHash(email, purpose, String(code))), Buffer.from(row.hash));
  if (!ok) { await q("UPDATE codes SET attempts=attempts+1 WHERE id=$1", [row.id]); bad(); }
  await q("UPDATE codes SET used=TRUE WHERE id=$1", [row.id]);
}
async function gemini(prompt, system) {
  const key = process.env.GEMINI_API_KEY;
  if (!key) throw Object.assign(new Error("সার্ভারে GEMINI_API_KEY সেট করা নেই"), { code: 500 });
  const body = { contents: [{ parts: [{ text: prompt }] }] };
  if (system) body.systemInstruction = { parts: [{ text: system }] };
  const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${process.env.GEMINI_MODEL || "gemini-3.5-flash-lite"}:generateContent`,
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
    const [a, b, c] = String(req.query.route || "").split("/").filter(Boolean);
    const body = req.body || {}, q = (s, p) => db().query(s, p);

    if (a === "auth") {
      const email = String(body.username || body.email || "").toLowerCase().trim(), pw = String(body.password || "");
      const user = async () => (await q("SELECT * FROM users WHERE username=$1", [email])).rows[0];
      const session = (u) => send(200, { token: sign(u.id), user: { username: u.username, name: u.name } });
      if (b === "register") {
        const name = String(body.name || "").trim();
        if (!EMAIL_RE.test(email) || email.length > 120) fail(422, "সঠিক ইমেইল দাও");
        if (!name || name.length > 60) fail(422, "নাম দাও");
        if (pw.length < 6) fail(422, "পাসওয়ার্ড কমপক্ষে ৬ অক্ষরের হতে হবে");
        const ex = await user();
        if (ex && ex.verified) fail(409, "এই ইমেইল দিয়ে আগেই আইডি খোলা আছে, লগইন করো");
        if (ex) await q("UPDATE users SET name=$1, pw=$2 WHERE id=$3", [name, hashPw(pw), ex.id]);
        else await q("INSERT INTO users(username,name,pw,verified) VALUES($1,$2,$3,FALSE)", [email, name, hashPw(pw)]);
        await sendCode(email, "verify");
        return send(201, { pending: true, email });
      }
      if (b === "login") {
        const u = await user();
        if (!u || !checkPw(pw, u.pw)) fail(401, "ইমেইল বা পাসওয়ার্ড ভুল");
        if (!u.verified) throw err(403, "আগে ইমেইল যাচাই করতে হবে", { needs_verify: true });
        return session(u);
      }
      if (b === "verify") {
        await useCode(email, "verify", body.code);
        const u = (await q("UPDATE users SET verified=TRUE WHERE username=$1 RETURNING id,username,name", [email])).rows[0];
        if (!u) fail(404, "আইডি পাওয়া যায়নি");
        return session(u);
      }
      if (b === "resend" || b === "forgot") {
        // অ্যাকাউন্ট আছে কিনা বোঝা যাবে না, তাই সবসময় একই উত্তর
        const u = await user();
        if (u && EMAIL_RE.test(email) && (b === "forgot" || !u.verified)) { try { await sendCode(email, b === "forgot" ? "reset" : "verify"); } catch (e) { if (e.code !== 429) throw e; } }
        return send(200, { ok: true });
      }
      if (b === "reset") {
        if (pw.length < 6) fail(422, "পাসওয়ার্ড কমপক্ষে ৬ অক্ষরের হতে হবে");
        await useCode(email, "reset", body.code);
        const u = (await q("UPDATE users SET pw=$1, verified=TRUE WHERE username=$2 RETURNING id,username,name", [hashPw(pw), email])).rows[0];
        if (!u) fail(404, "আইডি পাওয়া যায়নি");
        return session(u);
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
      const chats = (await q("SELECT c.id,c.doc_id,c.title,c.updated_at,d.name doc FROM chats c LEFT JOIN docs d ON d.id=c.doc_id WHERE c.user_id=$1 ORDER BY c.updated_at DESC LIMIT 6", [uid])).rows;
      const chatCount = Number((await q("SELECT COUNT(*) c FROM chats WHERE user_id=$1", [uid])).rows[0].c);
      const t = Number(sum.t);
      return send(200, { user, docs, recent, scores, chats, stats: { docs: docs.length, asks, chats: chatCount, avg: t ? Math.round((Number(sum.s) / t) * 100) : null } });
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
        await q("DELETE FROM messages WHERE chat_id IN (SELECT id FROM chats WHERE doc_id=$1 AND user_id=$2)", [Number(b), uid]);
        await q("DELETE FROM chats WHERE doc_id=$1 AND user_id=$2", [Number(b), uid]);
        await q("DELETE FROM events WHERE doc_id=$1 AND user_id=$2", [Number(b), uid]);
        await q("DELETE FROM docs WHERE id=$1 AND user_id=$2", [Number(b), uid]);
        return send(200, { ok: true });
      }
    }

    if (a === "chats") {
      if (req.method === "GET" && !b) return send(200, (await q("SELECT c.id,c.doc_id,c.title,c.updated_at,d.name doc FROM chats c LEFT JOIN docs d ON d.id=c.doc_id WHERE c.user_id=$1 ORDER BY c.updated_at DESC LIMIT 50", [uid])).rows);
      if (req.method === "GET" && b === "doc") return send(200, (await q("SELECT id,doc_id,title,updated_at FROM chats WHERE user_id=$1 AND doc_id=$2 ORDER BY updated_at DESC LIMIT 50", [uid, Number(c)])).rows);
      if (req.method === "GET" && b) {
        const chat = (await q("SELECT id,doc_id,title FROM chats WHERE id=$1 AND user_id=$2", [Number(b), uid])).rows[0];
        if (!chat) fail(404, "চ্যাট পাওয়া যায়নি");
        const messages = (await q("SELECT role,content,sources FROM messages WHERE chat_id=$1 ORDER BY id", [chat.id])).rows;
        return send(200, { chat, messages });
      }
      if (req.method === "DELETE" && b) {
        const chat = (await q("SELECT id FROM chats WHERE id=$1 AND user_id=$2", [Number(b), uid])).rows[0];
        if (chat) { await q("DELETE FROM messages WHERE chat_id=$1", [chat.id]); await q("DELETE FROM chats WHERE id=$1", [chat.id]); }
        return send(200, { ok: true });
      }
    }

    if (a === "messages" && req.method === "POST") {
      const { chat_id, doc_id, items } = body;
      if (!Number.isInteger(doc_id) || !Array.isArray(items) || !items.length || items.length > 4) fail(422, "মেসেজ সঠিক নয়");
      for (const it of items) {
        if (!["user", "assistant"].includes(it.role) || typeof it.content !== "string" || !it.content || it.content.length > 20000) fail(422, "মেসেজ সঠিক নয়");
        if (it.sources != null && (!Array.isArray(it.sources) || it.sources.length > 5 || !it.sources.every((s) => Number.isInteger(s.p) && typeof s.t === "string" && s.t.length <= 1500))) fail(422, "সোর্স সঠিক নয়");
      }
      if (!(await q("SELECT 1 FROM docs WHERE id=$1 AND user_id=$2", [doc_id, uid])).rows.length) fail(404, "ডকুমেন্ট পাওয়া যায়নি");
      let cid = chat_id;
      if (cid != null) {
        if (!(await q("SELECT 1 FROM chats WHERE id=$1 AND user_id=$2 AND doc_id=$3", [Number(cid), uid, doc_id])).rows.length) fail(404, "চ্যাট পাওয়া যায়নি");
      } else {
        const title = String((items.find((i) => i.role === "user") || items[0]).content).slice(0, 60);
        cid = (await q("INSERT INTO chats(user_id,doc_id,title) VALUES($1,$2,$3) RETURNING id", [uid, doc_id, title])).rows[0].id;
      }
      for (const it of items) await q("INSERT INTO messages(chat_id,role,content,sources) VALUES($1,$2,$3,$4)", [cid, it.role, it.content, it.sources ? JSON.stringify(it.sources) : null]);
      await q("UPDATE chats SET updated_at=now() WHERE id=$1", [cid]);
      return send(201, { chat_id: cid });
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
    send(e.code >= 400 && e.code < 600 ? e.code : 500, { error: e.code >= 400 && e.code < 600 ? e.message : "সার্ভারে সমস্যা হয়েছে", ...(e.code >= 400 && e.code < 600 ? e.extra || {} : {}) });
  }
};
handler.setPool = (p) => { pool = p; ready = null; };
module.exports = handler;
