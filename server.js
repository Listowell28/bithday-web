const express = require("express");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const cookieParser = require("cookie-parser");
const multer = require("multer");

const app = express();
const PORT = process.env.PORT || 3000;
const DATA_FILE = path.join(__dirname, "wishes.json");

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "birthday2026";
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;

const uploadDir = path.join(__dirname, "public", "uploads");
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadDir),
  filename: (req, file, cb) => {
    const uniqueSuffix = Date.now() + "-" + Math.round(Math.random() * 1E9);
    cb(null, uniqueSuffix + path.extname(file.originalname));
  }
});
const upload = multer({ 
  storage, limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => file.mimetype.startsWith("image/") ? cb(null, true) : cb(new Error("Only images"))
});

app.use(express.json());
app.use(cookieParser());

let wishes = [];
try { if (fs.existsSync(DATA_FILE)) wishes = JSON.parse(fs.readFileSync(DATA_FILE, "utf8")); } catch (e) {}
function saveWishes() { fs.writeFileSync(DATA_FILE, JSON.stringify(wishes, null, 2)); }

// AUTH HELPERS
function makeToken() {
  const ts = Date.now().toString();
  const hmac = crypto.createHmac("sha256", SESSION_SECRET).update(ts).digest("hex");
  return `${Buffer.from(ts).toString("base64")}.${hmac}`;
}
function verifyToken(token) {
  if (!token) return false;
  const [b64ts, hmac] = token.split(".");
  if (!b64ts || !hmac) return false;
  let ts;
  try { ts = Buffer.from(b64ts, "base64").toString(); } catch { return false; }
  const expected = crypto.createHmac("sha256", SESSION_SECRET).update(ts).digest("hex");
  if (hmac !== expected) return false;
  return Date.now() - parseInt(ts, 10) < SESSION_TTL_MS;
}
function requireAdmin(req, res, next) {
  if (verifyToken(req.cookies?.admin_token)) return next();
  res.status(401).json({ error: "Unauthorized" });
}

const adminClients = new Set(); // Admin streams (wishes)
const publicClients = new Map(); // Public streams (replies) - Maps ClientID -> Response

// ==========================================================
// 🟢 PROTECTED ADMIN ROUTES
// ==========================================================

app.get("/admin.html", (req, res) => {
  if (verifyToken(req.cookies?.admin_token)) return res.sendFile(path.join(__dirname, "private", "admin.html"));
  res.redirect("/admin-login.html");
});

app.get("/api/admin/stream", requireAdmin, (req, res) => {
  res.set({ "Content-Type": "text/event-stream", "Cache-Control": "no-cache, no-transform", Connection: "keep-alive", "X-Accel-Buffering": "no" });
  res.flushHeaders();
  for (const wish of wishes) res.write(`data: ${JSON.stringify(wish)}\n\n`);
  const keepAlive = setInterval(() => res.write(": ping\n\n"), 20000);
  adminClients.add(res);
  req.on("close", () => { clearInterval(keepAlive); adminClients.delete(res); });
});

app.delete("/api/admin/wishes", requireAdmin, (_, res) => {
  wishes = []; saveWishes(); res.json({ ok: true });
});

// NEW: Admin replies to a wish
app.post("/api/admin/reply", requireAdmin, (req, res) => {
  const { wishId, replyText } = req.body;
  const wish = wishes.find(w => w.id == wishId);
  
  if (!wish) return res.status(404).json({ error: "Wish not found" });
  
  wish.reply = replyText;
  saveWishes();

  // Push to the specific user who left the wish
  if (wish.clientId && publicClients.has(wish.clientId)) {
    const userRes = publicClients.get(wish.clientId);
    userRes.write(`data: ${JSON.stringify({ reply: replyText })}\n\n`);
  }

  res.json({ ok: true });
});

// ==========================================================
// 🔵 PUBLIC ROUTES
// ==========================================================

// NEW: Public listener for replies
app.get("/api/public/stream/:clientId", (req, res) => {
  const clientId = req.params.clientId;
  res.set({ "Content-Type": "text/event-stream", "Cache-Control": "no-cache, no-transform", Connection: "keep-alive", "X-Accel-Buffering": "no" });
  res.flushHeaders();
  
  publicClients.set(clientId, res);
  const keepAlive = setInterval(() => res.write(": ping\n\n"), 20000);

  req.on("close", () => {
    clearInterval(keepAlive);
    publicClients.delete(clientId);
  });
});

app.post("/api/wish", upload.single("photo"), (req, res) => {
  const message = (req.body.message || "").toString().trim().slice(0, 500);
  const name = (req.body.name || "Anonymous").toString().trim().slice(0, 30);
  const clientId = req.body.clientId; // NEW: Track who sent this
  
  if (!message) return res.status(400).json({ error: "Message is required" });

  const photoUrl = req.file ? `/uploads/${req.file.filename}` : null;
  const wish = {
    id: Date.now() + Math.random(),
    name, message, photo: photoUrl, clientId, // Save the clientId
    created_at: new Date().toISOString()
  };
  
  wishes.push(wish);
  saveWishes();

  const payload = `data: ${JSON.stringify(wish)}\n\n`;
  for (const client of adminClients) client.write(payload);

  res.json({ ok: true, wish });
});

app.get("/api/wishes", (_, res) => {
  res.json(wishes.map(w => ({ id: w.id, name: w.name, message: w.message, photo: w.photo, reply: w.reply, created_at: w.created_at })));
});

// ==========================================================
// 🟡 AUTH ROUTES & STATIC
// ==========================================================

app.post("/api/admin/login", (req, res) => {
  const { password } = req.body || {};
  if (!password || password !== ADMIN_PASSWORD) return res.status(401).json({ error: "Wrong password" });
  res.cookie("admin_token", makeToken(), { httpOnly: true, sameSite: "strict", maxAge: SESSION_TTL_MS });
  res.json({ ok: true });
});

app.post("/api/admin/logout", (req, res) => {
  res.clearCookie("admin_token");
  res.json({ ok: true });
});

app.use(express.static(path.join(__dirname, "public")));

app.listen(PORT, () => {
  console.log(`🎂 Birthday app running at http://localhost:${PORT}`);
});