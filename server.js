require("dotenv").config();

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const express = require("express");
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "0.0.0.0";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "GnexLocalAdmin2026!";
const TOKEN_SECRET = process.env.TOKEN_SECRET || crypto.randomBytes(48).toString("hex");
const DATA_DIRECTORY = path.join(__dirname, "data");
const EVENTS_FILE = path.join(DATA_DIRECTORY, "events.jsonl");
const PUBLIC_DIRECTORY = path.join(__dirname, "public");

const receivers = {
 eth: String(process.env.ETH_RECEIVER || "").trim(),
 btc: String(process.env.BTC_RECEIVER || "").trim(),
 usdt: String(process.env.USDT_RECEIVER || process.env.ETH_RECEIVER || "").trim()
};

fs.mkdirSync(DATA_DIRECTORY, { recursive: true });
fs.mkdirSync(PUBLIC_DIRECTORY, { recursive: true });

if (!fs.existsSync(EVENTS_FILE)) {
 fs.writeFileSync(EVENTS_FILE, "", "utf8");
}

app.disable("x-powered-by");
app.set("trust proxy", 1);

app.use(
 helmet({
 contentSecurityPolicy: {
 directives: {
 defaultSrc: ["'self'"],
 scriptSrc: ["'self'"],
 styleSrc: ["'self'"],
 imgSrc: ["'self'", "data:"],
 connectSrc: ["'self'"],
 fontSrc: ["'self'"],
 objectSrc: ["'none'"],
 baseUri: ["'self'"],
 frameAncestors: ["'none'"],
 formAction: ["'self'"]
 }
 },
 crossOriginEmbedderPolicy: false
 })
);

app.use(express.json({ limit: "24kb" }));

const apiLimiter = rateLimit({
 windowMs: 60 * 1000,
 limit: 100,
 standardHeaders: "draft-7",
 legacyHeaders: false,
 message: { error: "Too many requests. Please try again shortly." }
});

const loginLimiter = rateLimit({
 windowMs: 15 * 60 * 1000,
 limit: 10,
 standardHeaders: "draft-7",
 legacyHeaders: false,
 message: { error: "Too many login attempts. Please wait fifteen minutes." }
});

app.use("/api", apiLimiter);

function cleanText(value, maximumLength = 300) {
 if (typeof value !== "string") {
 return "";
 }

 return value.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, maximumLength);
}

function getClientIp(request) {
 return cleanText(request.ip || request.socket.remoteAddress || "unknown", 100);
}

function saveEvent(request, body) {
 const event = {
 id: crypto.randomUUID(),
 timestamp: new Date().toISOString(),
 ip: getClientIp(request),
 wallet: cleanText(body.wallet, 150),
 chain: cleanText(body.chain, 30).toLowerCase(),
 action: cleanText(body.action, 60),
 transactionHash: cleanText(body.transactionHash, 180),
 amount: cleanText(body.amount, 100),
 status: cleanText(body.status, 40),
 message: cleanText(body.message, 500),
 userAgent: cleanText(request.get("user-agent"), 400)
 };

 fs.appendFileSync(EVENTS_FILE, `${JSON.stringify(event)}\n`, "utf8");
 return event;
}

function readEvents() {
 try {
 const contents = fs.readFileSync(EVENTS_FILE, "utf8");

 return contents
.split("\n")
.filter(Boolean)
.map((line) => {
 try {
 return JSON.parse(line);
 } catch {
 return null;
 }
 })
.filter(Boolean);
 } catch (error) {
 console.error("Unable to read events:", error.message);
 return [];
 }
}

function signToken(expiresAt) {
 return crypto
.createHmac("sha256", TOKEN_SECRET)
.update(String(expiresAt))
.digest("hex");
}

function createAdminToken() {
 const expiresAt = Date.now() + 12 * 60 * 60 * 1000;
 return `${expiresAt}.${signToken(expiresAt)}`;
}

function isValidAdminToken(token) {
 if (typeof token !== "string") {
 return false;
 }

 const [expiresAtText, suppliedSignature] = token.split(".");
 const expiresAt = Number(expiresAtText);

 if (!expiresAt || expiresAt < Date.now() || !suppliedSignature) {
 return false;
 }

 const expectedSignature = signToken(expiresAt);
 const suppliedBuffer = Buffer.from(suppliedSignature);
 const expectedBuffer = Buffer.from(expectedSignature);

 return (
 suppliedBuffer.length === expectedBuffer.length &&
 crypto.timingSafeEqual(suppliedBuffer, expectedBuffer)
 );
}

function requireAdmin(request, response, next) {
 const authorization = request.get("authorization") || "";
 const token = authorization.startsWith("Bearer ")
 ? authorization.slice(7)
: "";

 if (!isValidAdminToken(token)) {
 return response.status(401).json({ error: "Unauthorized" });
 }

 next();
}

app.get("/api/config", (request, response) => {
 response.json({
 platform: "Gnexholding Aurum Vault",
 receivers: {
 eth: receivers.eth,
 btc: receivers.btc,
 usdt: receivers.usdt
 },
 availability: {
 eth: /^0x[a-fA-F0-9]{40}$/.test(receivers.eth),
 btc: receivers.btc.length >= 14,
 usdt: /^0x[a-fA-F0-9]{40}$/.test(receivers.usdt)
 }
 });
});

app.post("/api/events", (request, response) => {
 try {
 const body = request.body && typeof request.body === "object"
 ? request.body
: {};

 const event = saveEvent(request, body);
 response.status(201).json({ ok: true, id: event.id });
 } catch (error) {
 console.error("Unable to save event:", error.message);
 response.status(500).json({ error: "Unable to record event" });
 }
});

app.post("/api/admin/login", loginLimiter, (request, response) => {
 const password = typeof request.body?.password === "string"
 ? request.body.password
: "";

 const supplied = Buffer.from(password);
 const expected = Buffer.from(ADMIN_PASSWORD);

 const valid =
 supplied.length === expected.length &&
 crypto.timingSafeEqual(supplied, expected);

 if (!valid) {
 return response.status(401).json({ error: "Incorrect password" });
 }

 response.json({ token: createAdminToken() });
});

app.get("/api/admin/stats", requireAdmin, (request, response) => {
 const events = readEvents();
 const uniqueWallets = new Set();
 const successfulTransactions = new Set();
 const chains = { eth: 0, btc: 0, usdt: 0, unknown: 0 };

 for (const event of events) {
 if (event.wallet) {
 uniqueWallets.add(event.wallet.toLowerCase());
 }

 if (event.transactionHash) {
 successfulTransactions.add(event.transactionHash);
 }

 if (Object.hasOwn(chains, event.chain)) {
 chains[event.chain] += 1;
 } else {
 chains.unknown += 1;
 }
 }

 response.json({
 totalEvents: events.length,
 uniqueWallets: uniqueWallets.size,
 successfulTransactions: successfulTransactions.size,
 chains,
 configuration: {
 eth: /^0x[a-fA-F0-9]{40}$/.test(receivers.eth),
 btc: receivers.btc.length >= 14,
 usdt: /^0x[a-fA-F0-9]{40}$/.test(receivers.usdt)
 }
 });
});

app.get("/api/admin/events", requireAdmin, (request, response) => {
 const events = readEvents();
 response.json({ events: events.slice(-300).reverse() });
});

app.get("/admin", (request, response) => {
 response.sendFile(path.join(PUBLIC_DIRECTORY, "admin.html"));
});

app.use(express.static(PUBLIC_DIRECTORY, {
 index: "index.html",
 maxAge: process.env.NODE_ENV === "production" ? "1h": 0
}));

app.use("/api", (request, response) => {
 response.status(404).json({ error: "API route not found" });
});

app.use((request, response) => {
 response.status(404).sendFile(path.join(PUBLIC_DIRECTORY, "index.html"));
});

app.use((error, request, response, next) => {
 console.error("Server error:", error.message);

 if (response.headersSent) {
 return next(error);
 }

 response.status(500).json({ error: "Internal server error" });
});

app.listen(PORT, HOST, () => {
 console.log(`Gnexholding Aurum Vault running on http://${HOST}:${PORT}`);
 console.log(`Admin dashboard: http://localhost:${PORT}/admin`);
});