const express = require("express");
const cors = require("cors");
const http = require("http");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { WebSocketServer } = require("ws");

const PORT = process.env.PORT || 3001;
const ADMIN_EMAIL = "nielmanager@gmail.com";
const TOKEN_SECRET = process.env.TOKEN_SECRET || "fox-voice-chat-change-me-in-production";
const DATA_DIR = path.join(__dirname, "data");
const DB_PATH = path.join(DATA_DIR, "db.json");

fs.mkdirSync(DATA_DIR, { recursive: true });

function loadDb() {
  if (!fs.existsSync(DB_PATH)) {
    const initial = {
      users: {},
      emailIndex: {},
      rooms: [],
      agencies: [],
      hostApplications: [],
      coinSellers: [],
      managerHiring: [],
      managerApplications: []
    };
    fs.writeFileSync(DB_PATH, JSON.stringify(initial, null, 2), "utf8");
    return initial;
  }
  try {
    return JSON.parse(fs.readFileSync(DB_PATH, "utf8"));
  } catch (e) {
    return {
      users: {},
      emailIndex: {},
      rooms: [],
      agencies: [],
      hostApplications: [],
      coinSellers: [],
      managerHiring: [],
      managerApplications: []
    };
  }
}

let db = loadDb();
function saveDb() {
  const tmp = DB_PATH + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2), "utf8");
  fs.renameSync(tmp, DB_PATH);
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(":")) return false;
  const [salt, key] = stored.split(":");
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(key, "hex");
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function signToken(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto.createHmac("sha256", TOKEN_SECRET).update(body).digest("base64url");
  return `${body}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes(".")) return null;
  const [body, sig] = token.split(".");
  const expected = crypto.createHmac("sha256", TOKEN_SECRET).update(body).digest("base64url");
  if (sig !== expected) return null;
  try {
    return JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

function generateUnique6DigitId() {
  for (let i = 0; i < 5000; i++) {
    const id = String(Math.floor(100000 + Math.random() * 900000));
    if (!db.users[id]) return id;
  }
  return String(100000 + (Date.now() % 900000));
}

function sanitizeUser(u) {
  if (!u) return null;
  const { passwordHash, ...safe } = u;
  return safe;
}

function authMiddleware(req, res, next) {
  const hdr = req.headers.authorization || "";
  const token = hdr.startsWith("Bearer ") ? hdr.slice(7) : "";
  const decoded = verifyToken(token);
  if (!decoded || !decoded.userId || !db.users[decoded.userId]) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  req.user = db.users[decoded.userId];
  next();
}

function adminMiddleware(req, res, next) {
  if (!req.user || (req.user.email || "").toLowerCase() !== ADMIN_EMAIL) {
    return res.status(403).json({ error: "Forbidden: Admin only" });
  }
  next();
}

const app = express();
app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: "2mb" }));

app.get("/api/health", (req, res) => {
  res.json({ ok: true, service: "fox-voice-chat-backend", usersCount: Object.keys(db.users).length });
});

// --- AUTHENTICATION (PERMANENT ACCOUNTS, ZERO EXPIRATION) ---
function findOrCreateOAuthUser({ email, name, photo, provider, sub }) {
  const normEmail = (email || "").trim().toLowerCase();
  const existingId = normEmail ? db.emailIndex[normEmail] : null;
  if (existingId && db.users[existingId]) {
    const u = db.users[existingId];
    u.lastLoginAt = Date.now();
    if (photo && !u.photo) u.photo = photo;
    saveDb();
    return u;
  }
  const userId = generateUnique6DigitId();
  const u = {
    userId,
    email: normEmail,
    name: name || (normEmail ? normEmail.split("@")[0] : "User"),
    tag: provider === "google" ? "Google Verified" : provider === "facebook" ? "Facebook Verified" : "Member",
    provider,
    sub: sub || "",
    photo: photo || "",
    frame: "",
    issuedFrames: [],
    issuedRides: [],
    vipLevel: 0,
    coins: 0,
    diamonds: 0,
    charm: 0,
    level: 0,
    fans: 0,
    createdAt: Date.now(),
    lastLoginAt: Date.now()
  };
  db.users[userId] = u;
  if (normEmail) db.emailIndex[normEmail] = userId;
  saveDb();
  return u;
}

app.post("/api/auth/google", (req, res) => {
  const { email, name, photo, sub } = req.body || {};
  if (!email) return res.status(400).json({ error: "Email required" });
  const u = findOrCreateOAuthUser({ email, name, photo, provider: "google", sub });
  const token = signToken({ userId: u.userId, email: u.email });
  res.json({ token, user: sanitizeUser(u) });
});

app.post("/api/auth/facebook", (req, res) => {
  const { email, name, photo } = req.body || {};
  if (!email || !name) return res.status(400).json({ error: "Email and name required" });
  const u = findOrCreateOAuthUser({ email, name, photo, provider: "facebook" });
  const token = signToken({ userId: u.userId, email: u.email });
  res.json({ token, user: sanitizeUser(u) });
});

app.post("/api/auth/email/signup", (req, res) => {
  const { email, password, name } = req.body || {};
  const normEmail = (email || "").trim().toLowerCase();
  if (!normEmail || !password || !name) {
    return res.status(400).json({ error: "Email, password, and display name are required" });
  }
  if (db.emailIndex[normEmail]) {
    return res.status(409).json({ error: "Email already registered" });
  }
  const userId = generateUnique6DigitId();
  const u = {
    userId,
    email: normEmail,
    name: name.trim(),
    tag: "Member",
    provider: "email",
    passwordHash: hashPassword(password),
    photo: "",
    frame: "",
    issuedFrames: [],
    issuedRides: [],
    vipLevel: 0,
    coins: 0,
    diamonds: 0,
    charm: 0,
    level: 0,
    fans: 0,
    createdAt: Date.now(),
    lastLoginAt: Date.now()
  };
  db.users[userId] = u;
  db.emailIndex[normEmail] = userId;
  saveDb();
  const token = signToken({ userId: u.userId, email: u.email });
  res.json({ token, user: sanitizeUser(u) });
});

app.post("/api/auth/email/login", (req, res) => {
  const { email, password } = req.body || {};
  const normEmail = (email || "").trim().toLowerCase();
  const uid = db.emailIndex[normEmail];
  const u = uid ? db.users[uid] : null;
  if (!u || !verifyPassword(password || "", u.passwordHash)) {
    return res.status(401).json({ error: "Invalid email or password" });
  }
  u.lastLoginAt = Date.now();
  saveDb();
  const token = signToken({ userId: u.userId, email: u.email });
  res.json({ token, user: sanitizeUser(u) });
});

app.post("/api/auth/account-id", (req, res) => {
  const { userId, password } = req.body || {};
  const u = db.users[(userId || "").trim()];
  if (!u || !verifyPassword(password || "", u.passwordHash)) {
    return res.status(401).json({ error: "Invalid 6-digit User ID or password" });
  }
  u.lastLoginAt = Date.now();
  saveDb();
  const token = signToken({ userId: u.userId, email: u.email });
  res.json({ token, user: sanitizeUser(u) });
});

// --- USER PROFILE ---
app.get("/api/me", authMiddleware, (req, res) => {
  res.json({ user: sanitizeUser(req.user) });
});

app.post("/api/me/profile", authMiddleware, (req, res) => {
  const { name, tag, photo, frame } = req.body || {};
  if (typeof name === "string" && name.trim()) req.user.name = name.trim().slice(0, 24);
  if (typeof tag === "string") req.user.tag = tag.trim().slice(0, 32);
  if (typeof photo === "string") req.user.photo = photo;
  if (typeof frame === "string") req.user.frame = frame;
  saveDb();
  res.json({ user: sanitizeUser(req.user) });
});

// --- ROOMS ---
app.get("/api/rooms", (req, res) => {
  res.json({ rooms: db.rooms });
});

app.post("/api/rooms", authMiddleware, (req, res) => {
  const { title, subtitle, cover } = req.body || {};
  if (!title || !title.trim()) return res.status(400).json({ error: "Room title required" });
  const room = {
    id: String(Math.floor(1000000 + Math.random() * 9000000)),
    title: title.trim().toUpperCase(),
    subtitle: (subtitle || "Welcome to my voice room!").trim(),
    host: req.user.name,
    hostId: req.user.userId,
    listeners: 1,
    svip: req.user.vipLevel > 0 ? `VIP${req.user.vipLevel}` : "",
    svipClass: req.user.vipLevel > 0 ? "svip-1" : "border border-slate-200",
    artBg: "from-purple-900 via-fuchsia-800 to-amber-500",
    artEmoji: "🎙️",
    cover: cover || "",
    tab: "Hot",
    createdAt: Date.now()
  };
  db.rooms.unshift(room);
  saveDb();
  res.json({ room });
});

// --- AGENCIES & HOST APPLICATIONS ---
app.get("/api/agencies", (req, res) => {
  res.json({ agencies: db.agencies });
});

app.post("/api/agencies/apply", authMiddleware, (req, res) => {
  const { agencyId, agencyName } = req.body || {};
  if (!agencyId) return res.status(400).json({ error: "Agency ID required" });
  const appRec = {
    id: crypto.randomUUID(),
    uid: req.user.userId,
    name: req.user.name,
    email: req.user.email,
    agencyId,
    agencyName: agencyName || agencyId,
    status: "Pending",
    createdAt: Date.now()
  };
  db.hostApplications.unshift(appRec);
  saveDb();
  res.json({ application: appRec });
});

// --- COIN SELLERS BY COUNTRY ---
app.get("/api/coin-sellers", (req, res) => {
  const country = (req.query.country || "").trim();
  const sellers = country
    ? db.coinSellers.filter(s => s.country.toLowerCase() === country.toLowerCase())
    : db.coinSellers;
  res.json({ sellers });
});

// --- MANAGER HIRING (ALL COUNTRIES) ---
app.get("/api/manager-hiring", (req, res) => {
  const country = (req.query.country || "ALL").trim();
  const openings = country === "ALL"
    ? db.managerHiring
    : db.managerHiring.filter(o => o.country === country || o.country === "ALL");
  res.json({ openings });
});

app.post("/api/manager-hiring/apply", authMiddleware, (req, res) => {
  const { country, contact, exp } = req.body || {};
  if (!country || !contact || !exp) return res.status(400).json({ error: "All fields required" });
  const appRec = {
    id: crypto.randomUUID(),
    uid: req.user.userId,
    name: req.user.name,
    email: req.user.email,
    country,
    contact,
    exp,
    createdAt: Date.now()
  };
  db.managerApplications.unshift(appRec);
  saveDb();
  res.json({ application: appRec });
});

// --- ADMIN PANEL (STRICTLY nielmanager@gmail.com ONLY) ---
app.post("/api/admin/issue", authMiddleware, adminMiddleware, (req, res) => {
  const { target, type, value } = req.body || {};
  const key = (target || "").trim();
  const uid = db.users[key] ? key : db.emailIndex[key.toLowerCase()];
  const user = uid ? db.users[uid] : null;
  if (!user) return res.status(404).json({ error: "Target user not found" });

  if (type === "frame") {
    if (!user.issuedFrames.includes(value)) user.issuedFrames.push(value);
  } else if (type === "ride") {
    if (!user.issuedRides.includes(value)) user.issuedRides.push(value);
  } else if (type === "vip") {
    user.vipLevel = Number(value) || 1;
  } else if (type === "coins") {
    user.coins = (user.coins || 0) + (Number(value) || 0);
  } else if (type === "password_reset") {
    user.passwordHash = hashPassword(String(value));
  } else {
    return res.status(400).json({ error: "Unknown issue type" });
  }
  saveDb();
  res.json({ ok: true, user: sanitizeUser(user) });
});

app.get("/api/admin/overview", authMiddleware, adminMiddleware, (req, res) => {
  res.json({
    agencies: db.agencies,
    hostApplications: db.hostApplications,
    coinSellers: db.coinSellers,
    managerHiring: db.managerHiring,
    managerApplications: db.managerApplications
  });
});

app.post("/api/admin/agencies", authMiddleware, adminMiddleware, (req, res) => {
  const { name, owner } = req.body || {};
  if (!name || !owner) return res.status(400).json({ error: "Name and owner required" });
  const ag = { id: "AG-" + Math.floor(1000 + Math.random() * 9000), name: name.trim(), owner: owner.trim() };
  db.agencies.unshift(ag);
  saveDb();
  res.json({ agency: ag });
});

app.delete("/api/admin/agencies/:id", authMiddleware, adminMiddleware, (req, res) => {
  db.agencies = db.agencies.filter(a => a.id !== req.params.id);
  saveDb();
  res.json({ ok: true });
});

app.post("/api/admin/coin-sellers", authMiddleware, adminMiddleware, (req, res) => {
  const { country, name, link } = req.body || {};
  if (!country || !name || !link) return res.status(400).json({ error: "Country, name, and link required" });
  const seller = { id: crypto.randomUUID(), country, name: name.trim(), link: link.trim() };
  db.coinSellers.unshift(seller);
  saveDb();
  res.json({ seller });
});

app.delete("/api/admin/coin-sellers/:id", authMiddleware, adminMiddleware, (req, res) => {
  db.coinSellers = db.coinSellers.filter(s => s.id !== req.params.id);
  saveDb();
  res.json({ ok: true });
});

app.post("/api/admin/manager-hiring", authMiddleware, adminMiddleware, (req, res) => {
  const { country, role } = req.body || {};
  if (!country || !role) return res.status(400).json({ error: "Country and role required" });
  const opening = { id: crypto.randomUUID(), country, role: role.trim() };
  db.managerHiring.unshift(opening);
  saveDb();
  res.json({ opening });
});

// --- WEBSOCKET REAL-TIME ROOM CHAT & EVENTS ---
const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: "/ws" });
const roomClients = new Map();

wss.on("connection", (ws, req) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const roomId = url.searchParams.get("roomId") || "lobby";
  if (!roomClients.has(roomId)) roomClients.set(roomId, new Set());
  roomClients.get(roomId).add(ws);

  ws.on("message", raw => {
    try {
      const msg = JSON.parse(raw.toString());
      const peers = roomClients.get(roomId) || new Set();
      const out = JSON.stringify(msg);
      peers.forEach(client => {
        if (client.readyState === 1) client.send(out);
      });
    } catch {}
  });

  ws.on("close", () => {
    roomClients.get(roomId)?.delete(ws);
  });
});

server.listen(PORT, () => {
  console.log(`FOX Voice Chat Backend running on port ${PORT}`);
});
