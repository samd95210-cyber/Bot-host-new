// Env: ADMIN_PASSWORD, BOT_SECRET, FIREBASE_URL, FIREBASE_SERVICE_ACCOUNT (the service account JSON)
const http = require("http"), fs = require("fs"), path = require("path"), crypto = require("crypto");
const { ADMIN_PASSWORD, BOT_SECRET, PORT = 3000, TRUST_PROXY } = process.env;
if (!ADMIN_PASSWORD || !BOT_SECRET) { console.error("Set ADMIN_PASSWORD and BOT_SECRET"); process.exit(1); }
const WAIT = 5000, DAY = 86400000, IP_LIMIT = 3;
const admin = require("firebase-admin");
admin.initializeApp({ credential: admin.credential.cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT)), databaseURL: process.env.FIREBASE_URL });
const ref = admin.database().ref("app");
let db;
const fill = v => ({ keys: v?.keys || [], claims: v?.claims || [], ads: { top: "", bottom: "", full: "", ...v?.ads } });
const ready = new Promise(done => ref.on("value", s => { db = fill(s.val()); done(); }));
const save = () => {};
const sessions = new Map(), fails = new Map();
const same = (a, b) => crypto.timingSafeEqual(...[a, b].map(x => crypto.createHash("sha256").update(String(x || "")).digest()));

const routes = {
  status(b, c) {
    const claim = c.mine.find(x => x.device === c.device);
    const locked = claim || c.byIp.length >= IP_LIMIT;
    let x = sessions.get(c.device);
    if (!x) sessions.set(c.device, x = { token: crypto.randomUUID(), done: 0, at: Date.now() });
    return { sessionToken: x.token, completedSteps: [1, 2, 3].slice(0, x.done), activeKey: claim?.key || null,
      cooldownUntil: locked ? (claim || c.byIp[0]).at + DAY : 0, ads: db.ads };
  },
  "step-complete"(b, c) {
    const x = sessions.get(c.device);
    if (c.locked) throw "You already used your limit. Try again later.";
    if (!x || b.sessionToken !== x.token || b.step !== x.done + 1) throw "Session expired. Refresh the page.";
    if (Date.now() - x.at < WAIT) throw "Watch the full ad first.";
    x.done++; x.at = Date.now();
    return { sessionToken: x.token, completedSteps: [1, 2, 3].slice(0, x.done) };
  },
  "claim-key"(b, c) {
    if (c.locked) throw "You already used your limit. Try again later.";
    const x = sessions.get(c.device);
    if (x?.done !== 3 || b.sessionToken !== x.token) throw "Watch all 3 ads first.";
    const k = db.keys.find(k => !k.claimedAt);
    if (!k) throw "Out of keys. Please check back soon.";
    const at = Date.now(); k.claimedAt = at;
    db.claims.push({ device: c.device, ip: c.ip, key: k.key, at }); 
    return { key: k.key, cooldownUntil: at + DAY };
  },
  "admin/info": () => ({ unused: db.keys.filter(k => !k.claimedAt).length, total: db.keys.length, ads: db.ads }),
  "admin/keys"(b) {
    const have = new Set(db.keys.map(k => k.key));
    let added = 0;
    for (const key of String(b.keys || "").split(/\s+/)) if (key && !have.has(key)) { have.add(key); db.keys.push({ key }); added++; }
    save(); return { added };
  },
  "admin/ads"(b) { for (const n of ["top", "bottom", "full"]) db.ads[n] = String(b[n] || ""); save(); return {}; },
  // Your bot calls this when a user sends /redeem KEY
  "bot/redeem"(b) {
    const k = db.keys.find(k => k.key === b.key && k.claimedAt);
    if (!k || k.usedBy) throw "Invalid or already used key.";
    if (!b.userId) throw "userId is required.";
    k.usedBy = String(b.userId); save(); return { ok: true };
  }
};

http.createServer((req, res) => {
  const url = req.url.split("?")[0];
  const send = (code, body, type = "application/json") => { res.writeHead(code, { "Content-Type": type, "Cache-Control": "no-store" }); res.end(body); };
  if (req.method === "GET") {
    const file = { "/": "index.html", "/admin": "admin.html" }[url];
    return file ? send(200, fs.readFileSync(path.join(__dirname, "public", file)), "text/html; charset=utf-8") : send(404, "Not found", "text/plain");
  }
  let raw = "";
  req.on("data", d => { raw += d; if (raw.length > 2e6) req.destroy(); });
  req.on("end", async () => {
    await ready;
    try {
      const name = url.replace("/api/", ""), fn = Object.hasOwn(routes, name) && routes[name];
      if (!fn) return send(404, "{}");
      const b = JSON.parse(raw || "{}");
      const ip = (TRUST_PROXY && req.headers["x-forwarded-for"]?.split(",").pop().trim()) || req.socket.remoteAddress;
      if (name.startsWith("admin/") || name.startsWith("bot/")) {
        const f = fails.get(ip);
        if (f && f.n >= 10 && Date.now() - f.at < 900000) throw "Too many attempts. Wait 15 minutes.";
        const ok = name.startsWith("admin/") ? same(req.headers["x-secret"], ADMIN_PASSWORD) : same(req.headers["x-secret"], BOT_SECRET);
        if (!ok) { fails.set(ip, { n: (f?.n || 0) + 1, at: Date.now() }); return send(401, '{"error":"Wrong password."}'); }
      }
      const device = String(b.deviceId || "").slice(0, 64);
      if (!device && !name.includes("/")) throw "Missing device.";
      let out, error;
      const run = () => {
        const mine = db.claims.filter(x => Date.now() - x.at < DAY);
        const byIp = mine.filter(x => x.ip === ip);
        const locked = mine.some(x => x.device === device) || byIp.length >= IP_LIMIT;
        out = fn(b, { ip, device, mine, byIp, locked });
      };
      if (["claim-key", "admin/keys", "admin/ads", "bot/redeem"].includes(name)) {
        const t = await ref.transaction(v => {
          db = fill(v); error = null;
          try { run(); return db; } catch (e) { error = e; }
        }, undefined, false);
        if (error) throw error;
        if (!t.committed) throw "Busy. Try again.";
        if (name === "claim-key") sessions.delete(device);
      } else run();
      send(200, JSON.stringify(out));
    } catch (e) { send(400, JSON.stringify({ error: typeof e === "string" ? e : "Request failed." })); }
  });
}).listen(PORT, () => console.log("Running on port " + PORT));
