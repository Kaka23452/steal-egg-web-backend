'use strict';

/*
 * Steal An Egg SaaS Backend
 * Node.js 20+
 *
 * Uses the existing schema:
 * users, api_keys, egg_pet_map, location_alias,
 * stocks, processed_messages
 *
 * Do not put Discord bot tokens or database credentials in frontend HTML.
 *
 * FIXES (2026-12-04):
 * 1. loadSpawnEvents() is now called in start() — previously it was defined
 *    but never invoked, so spawn-events.json was written but never read and
 *    recentEvents started empty after every restart (no SSE replay).
 * 2. WORLD_EVENT check now only runs when the payload has NO valid tier+egg.
 *    Previously a spawn whose text mentioned "butterfly bloom"/"tidal surge"
 *    was misclassified as a world event and never broadcast as a spawn.
 *
 * SPEED FIX (2026-12-05): The webhook handler used to broadcast the SSE
 * event only AFTER two awaited DB round-trips (processed_messages +
 * stocks), so every spawn reached the overlay 0.5-2s late. Now the SSE
 * broadcast happens FIRST (milliseconds after the webhook arrives) and
 * the DB inserts run in the background after the response. Dedup is done
 * in-memory (seenMessageIds, preloaded from DB on startup) so no DB
 * round-trip is needed before broadcast.
 *
 * DISCORD MERGE / SPEED FIX 2 (2026-12-05): End-to-end latency was ~60s
 * (Discord message -> overlay card), target is ~2s. The slow hop was the
 * separate Wispbyte bot on a free host (FREE-EU-RQ-01) + the webhook HTTP
 * round-trip. The Discord client is now EMBEDDED in this backend: when
 * DISCORD_BOT_TOKEN is set, the backend itself connects to Discord's
 * gateway, parses spawn messages (same parser as the old bot) and calls
 * publishSpawn IN-PROCESS — no separate bot, no webhook hop. The old
 * Wispbyte bot must be STOPPED to avoid duplicates (the in-memory dedup
 * also guards against double-broadcast). The /api/bot-webhook endpoint
 * is kept for backward compatibility. Requires `npm install discord.js`.
 * Each spawn logs [DISCORD FAST] with the true Discord->broadcast time.
 */

require('dotenv').config();

const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const mysql = require('mysql2/promise');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// [DISCORD MERGE] discord.js is optional — the backend still runs (webhook
// mode) without it. Install with `npm install discord.js` to enable the
// embedded Discord bot.
let DiscordClient = null;
let DiscordGatewayIntentBits = null;
let DiscordPartials = null;
try {
  const dj = require('discord.js');
  DiscordClient = dj.Client;
  DiscordGatewayIntentBits = dj.GatewayIntentBits;
  DiscordPartials = dj.Partials;
} catch (e) {
  // discord.js not installed — embedded bot disabled, webhook still works.
}

const app = express();

const PORT = Number(process.env.PORT || 4000);
const JWT_SECRET = process.env.JWT_SECRET || '';
const MASTER_USERNAME = process.env.MASTER_USERNAME || '';
const MASTER_PASSWORD = process.env.MASTER_PASSWORD || '';
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET || '';
const DISCORD_CHANNEL_ID = process.env.DISCORD_CHANNEL_ID || '';

// [DISCORD MERGE] Same token + channels the old Wispbyte bot used.
const DISCORD_BOT_TOKEN = process.env.DISCORD_BOT_TOKEN || '';
const DISCORD_TARGET_CHANNEL_ID =
  process.env.TARGET_CHANNEL_ID || '1481988219028508673';
// [FIX 2026-12-06] 1481988218084917381 SRblox ka SERVER ID hai, channel nahi —
// embedded bot ko isse "Unknown Channel" aata hai (Wispbyte bot me bhi yehi
// bug tha, wahan EXCLUDED_CHANNEL_ID se fix hua). Sirf asli spawn channel
// 1481988219028508673 watch karo.
const DISCORD_EXCLUDED_CHANNEL_ID = '1481988218084917381';
const DISCORD_ALLOWED_CHANNEL_IDS = new Set([
  DISCORD_TARGET_CHANNEL_ID,
  '1481988219028508673',
].filter(Boolean).filter(id => id !== DISCORD_EXCLUDED_CHANNEL_ID));
// [FIX 2026-12-06] Embedded catch-up bhi sirf last 60 min recover kare
// (Wispbyte bot jaisa) — warna ghante purane spawns box ko flood kar denge.
const DISCORD_CATCHUP_MAX_AGE_MS = 60 * 60 * 1000;

const PUBLIC_DIR = path.join(__dirname, 'public');
const SPAWN_STORE =
  process.env.SPAWN_STORE || path.join(__dirname, 'spawn-events.json');

const MAX_EVENTS = 100;
const HEARTBEAT_MS = 25000;
const CLIENTS = new Set();
const recentEvents = [];
const seenMessageIds = new Set();

let pool = null;
let databaseConnected = false;
let lastWebhookAt = null;
let lastMessage = null;
const serverStartedAt = new Date().toISOString();

/* -------------------- BASIC CONFIGURATION -------------------- */

app.disable('x-powered-by');

app.use(cors({
  origin: process.env.CORS_ORIGIN
    ? process.env.CORS_ORIGIN.split(',').map(x => x.trim())
    : true,
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: [
    'Content-Type',
    'Authorization',
    'X-API-Key',
    'X-Webhook-Secret'
  ]
}));

app.use(express.json({ limit: '256kb' }));
app.use(express.urlencoded({ extended: false, limit: '64kb' }));

function str(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function sendError(res, status, message) {
  return res.status(status).json({ success: false, error: message });
}

function needDb(res) {
  if (!pool || !databaseConnected) {
    sendError(res, 503, 'Database is not available');
    return false;
  }
  return true;
}

function safeEqual(a, b) {
  const left = Buffer.from(String(a || ''));
  const right = Buffer.from(String(b || ''));
  return left.length === right.length &&
    crypto.timingSafeEqual(left, right);
}

function hashApiKey(key) {
  return crypto.createHash('sha256').update(key).digest('hex');
}

function createApiKey() {
  return 'sae_' + crypto.randomBytes(32).toString('hex');
}

function getBearerToken(req) {
  const match = str(req.headers.authorization)
    .match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : '';
}

function signToken(payload) {
  if (JWT_SECRET.length < 32) {
    throw new Error('JWT_SECRET must be at least 32 characters');
  }
  return jwt.sign(payload, JWT_SECRET, {
    expiresIn: process.env.JWT_EXPIRES_IN || '12h',
    issuer: 'steal-egg-backend'
  });
}

function verifyToken(token) {
  if (JWT_SECRET.length < 32) {
    throw new Error('JWT_SECRET is not configured securely');
  }
  return jwt.verify(token, JWT_SECRET, {
    issuer: 'steal-egg-backend'
  });
}

/* -------------------- DATABASE -------------------- */

function createDatabasePool() {
  const connectionString =
    process.env.TIDB_DATABASE_URL ||
    process.env.DATABASE_URL;

  const commonOptions = {
    waitForConnections: true,
    connectionLimit: Number(process.env.DB_CONNECTION_LIMIT || 5),
    queueLimit: 0,
    enableKeepAlive: true,
    connectTimeout: 15000,
    decimalNumbers: true
  };

  if (connectionString) {
    const url = new URL(connectionString);
    if (!['mysql:', 'mysql2:'].includes(url.protocol)) {
      throw new Error('Database URL must use mysql://');
    }

    const options = {
      ...commonOptions,
      host: url.hostname,
      port: Number(url.port || 3306),
      user: decodeURIComponent(url.username),
      password: decodeURIComponent(url.password),
      database: decodeURIComponent(url.pathname.replace(/^\//, '')),
      charset: 'utf8mb4'
    };

    if (url.searchParams.get('ssl') ||
        url.searchParams.get('sslaccept')) {
      options.ssl = { minVersion: 'TLSv1.2' };
    }

    return mysql.createPool(options);
  }

  const host = process.env.DB_HOST;
  const user = process.env.DB_USER;
  const database = process.env.DB_NAME;

  if (!host || !user || !database) {
    console.error(
      '[Database] Set TIDB_DATABASE_URL / DATABASE_URL ' +
      'or DB_HOST, DB_USER, DB_NAME'
    );
    return null;
  }

  return mysql.createPool({
    ...commonOptions,
    host,
    port: Number(process.env.DB_PORT || 4000),
    user,
    password: process.env.DB_PASSWORD || '',
    database,
    charset: 'utf8mb4',
    ssl: process.env.DB_SSL === 'false'
      ? undefined
      : { minVersion: 'TLSv1.2' }
  });
}

async function checkDatabase() {
  if (!pool) {
    databaseConnected = false;
    return false;
  }

  try {
    const connection = await pool.getConnection();
    await connection.query('SELECT 1');
    connection.release();
    databaseConnected = true;
  } catch (error) {
    databaseConnected = false;
    console.error('[Database check]', error.message);
  }

  return databaseConnected;
}

/* -------------------- SESSION AUTH -------------------- */

function verifySession(req, expectedRole) {
  try {
    const token = getBearerToken(req);
    if (!token) return null;

    const payload = verifyToken(token);
    if (!payload || payload.role !== expectedRole) return null;

    if (expectedRole === 'buyer') {
      const userId = Number(payload.userId ?? payload.id ?? payload.sub);
      if (!Number.isSafeInteger(userId) || userId < 1) return null;
      return { ...payload, userId, id: userId };
    }

    return payload;
  } catch {
    return null;
  }
}

function requireBuyer(req, res, next) {
  const session = verifySession(req, 'buyer');
  if (!session || !session.userId) {
    return sendError(res, 401, 'Buyer login required');
  }

  req.buyer = { id: session.userId, email: str(session.email) };
  req.auth = session;
  next();
}

function requireAdmin(req, res, next) {
  const session = verifySession(req, 'admin');
  if (!session) return sendError(res, 401, 'Admin login required');
  req.admin = session;
  req.auth = session;
  next();
}

async function findValidApiKey(apiKey) {
  if (!pool || !apiKey) return null;

  const [rows] = await pool.execute(
    `SELECT k.id, k.user_id
       FROM api_keys k
       INNER JOIN users u ON u.id = k.user_id
      WHERE k.key_hash = ?
        AND k.is_active = 1
        AND (k.expires_at IS NULL OR k.expires_at > UTC_TIMESTAMP())
        AND u.is_active = 1
      LIMIT 1`,
    [hashApiKey(apiKey)]
  );

  if (!rows.length) return null;

  await pool.execute(
    'UPDATE api_keys SET last_used_at = UTC_TIMESTAMP() WHERE id = ?',
    [rows[0].id]
  );

  return rows[0];
}

async function requireApiKey(req, res, next) {
  if (!needDb(res)) return;

  const key = str(req.headers['x-api-key']) || str(req.query.apiKey);
  if (!key) return sendError(res, 401, 'API key required');

  try {
    const record = await findValidApiKey(key);
    if (!record) {
      return sendError(res, 401, 'Invalid, expired, or inactive API key');
    }

    req.apiKeyRecord = record;
    next();
  } catch (error) {
    console.error('[API key auth]', error.message);
    return sendError(res, 500, 'Could not validate API key');
  }
}

/* -------------------- SPAWN EVENT STORAGE -------------------- */

function loadSpawnEvents() {
  try {
    if (!fs.existsSync(SPAWN_STORE)) return;
    const parsed = JSON.parse(fs.readFileSync(SPAWN_STORE, 'utf8'));
    if (Array.isArray(parsed)) {
      recentEvents.push(...parsed.slice(-MAX_EVENTS));
    }
  } catch (error) {
    console.error('[Spawn store load]', error.message);
  }
}

async function preloadSeenMessageIds() {
  // [SPEED FIX] Load recent processed messageIds into memory so the
  // webhook handler can dedup WITHOUT a DB round-trip before broadcast.
  // The bot's restart catch-up re-sends the last 50 messages; preloading
  // 1000 covers that window.
  if (!pool || !databaseConnected) return;
  try {
    const [rows] = await pool.execute(
      'SELECT message_id FROM processed_messages ORDER BY processed_at DESC LIMIT 1000'
    );
    let n = 0;
    for (const r of rows) {
      if (r.message_id) { seenMessageIds.add(String(r.message_id)); n++; }
    }
    console.log(`[Dedup] Preloaded ${n} recent messageIds into memory`);
  } catch (error) {
    console.error('[Dedup preload]', error.message);
  }
}

function persistSpawnEvents() {
  try {
    fs.mkdirSync(path.dirname(SPAWN_STORE), { recursive: true });
    const temp = SPAWN_STORE + '.tmp';
    fs.writeFileSync(temp, JSON.stringify(recentEvents, null, 2));
    fs.renameSync(temp, SPAWN_STORE);
  } catch (error) {
    console.error('[Spawn store save]', error.message);
  }
}

function normalizeTier(value) {
  const tiers = {
    secret: 'Secret',
    divine: 'Divine',
    eternal: 'Eternal'
  };
  return tiers[str(value).toLowerCase()] || '';
}

function broadcastEvent(event) {
  const packet = `data: ${JSON.stringify(event)}\n\n`;
  for (const client of CLIENTS) {
    try {
      client.write(packet);
    } catch {
      CLIENTS.delete(client);
    }
  }
}

/* WORLD_EVENT_PATCH_V1 — Discord world events (Butterfly Bloom / Tidal Surge).
   Ye pet spawn NAHI hote (inme tier/eggName nahi hota), isiliye publishSpawn
   inhe 400 dekar phenk deta tha. Ye function inhe SSE par bhejta hai taaki
   dashboard par popup + voice + time sync chale. */
function publishWorldEvent(kind, text, payload) {
  const name = kind === 'butterfly' ? 'BUTTERFLY BLOOM' : 'TIDAL SURGE';
  const messageId = str(
    (payload && (payload.messageId || payload.message_id)) || ''
  );
  const event = {
    id: messageId || null,
    messageId: messageId || null,
    type: 'WORLD_EVENT',
    kind,
    name,
    rawMessage: text,
    content: text,
    description: text,
    time: (payload && (payload.time || payload.timestamp || payload.spawnedAt)) || new Date().toISOString(),
    receivedAt: new Date().toISOString()
  };
  try {
    recentEvents.push(event);
    if (recentEvents.length > 100) recentEvents.splice(0, recentEvents.length - 100);
  } catch (e) {}
  try {
    const line = 'data: ' + JSON.stringify(event) + '\n\n';
    for (const client of CLIENTS) { try { client.write(line); } catch (e) {} }
  } catch (e) {}
  lastWebhookAt = new Date().toISOString();
  lastMessage = event;
  return event;
}

function publishSpawn(input) {
  const tier = normalizeTier(input.tier || input.rarity);
  const eggName = str(input.eggName || input.egg_name || input.egg);
  const petName = str(input.petName || input.pet_name || input.pet);
  const location = str(
    input.location || input.spawnLocation || input.spawn_location
  );
  const time = input.time || input.timestamp || input.spawnedAt ||
    new Date().toISOString();

  let spawned = str(
    input.spawned || input.spawnedLabel || input.spawned_label
  );

  // If no human-readable label was supplied, derive it from the spawn time.
  if (!spawned) {
    const parsedTime = new Date(time);
    if (!Number.isNaN(parsedTime.getTime())) {
      const elapsedSeconds = Math.max(
        0, Math.floor((Date.now() - parsedTime.getTime()) / 1000)
      );

      if (elapsedSeconds < 60) {
        spawned = elapsedSeconds <= 5
          ? 'Just now'
          : `${elapsedSeconds} seconds ago`;
      } else if (elapsedSeconds < 3600) {
        const minutes = Math.floor(elapsedSeconds / 60);
        spawned = `${minutes} minute${minutes === 1 ? '' : 's'} ago`;
      } else if (elapsedSeconds < 86400) {
        const hours = Math.floor(elapsedSeconds / 3600);
        spawned = `${hours} hour${hours === 1 ? '' : 's'} ago`;
      } else {
        const days = Math.floor(elapsedSeconds / 86400);
        spawned = `${days} day${days === 1 ? '' : 's'} ago`;
      }
    }
  }

  if (!tier || !eggName) {
    return {
      ok: false,
      error: 'Supported tier and eggName are required'
    };
  }

  const event = {
    type: 'SPAWN',
    tier,
    eggName,
    petName: petName || null,
    location: location || null,
    spawned: spawned || null,
    time,
    receivedAt: new Date().toISOString()
  };

  recentEvents.push(event);
  while (recentEvents.length > MAX_EVENTS) recentEvents.shift();

  lastWebhookAt = new Date().toISOString();
  lastMessage = event;
  persistSpawnEvents();
  broadcastEvent(event);

  return { ok: true, event };
}


/* -------------------- HEALTH -------------------- */

app.get('/health', async (req, res) => {
  const dbOk = await checkDatabase();
  res.status(dbOk ? 200 : 503).json({
    success: dbOk,
    status: dbOk ? 'ok' : 'degraded',
    service: 'steal-egg-saas-backend',
    databaseConnected: dbOk,
    webhookReceived: Boolean(lastWebhookAt),
    lastWebhookAt,
    activeSchedules: recentEvents.length,
    activeSseClients: CLIENTS.size,
    uptimeSeconds: Math.floor(process.uptime()),
    startedAt: serverStartedAt
  });
});

app.get('/health/database', async (req, res) => {
  const ok = await checkDatabase();
  res.status(ok ? 200 : 503).json({
    success: ok,
    databaseConnected: ok
  });
});

/* -------------------- ADMIN LOGIN -------------------- */

app.post('/api/admin/login', (req, res) => {
  const username = str(req.body?.username);
  const password = str(req.body?.password);

  if (!MASTER_USERNAME || !MASTER_PASSWORD) {
    return sendError(res, 503, 'Admin credentials are not configured');
  }

  if (!safeEqual(username, MASTER_USERNAME) ||
      !safeEqual(password, MASTER_PASSWORD)) {
    return sendError(res, 401, 'Invalid admin credentials');
  }

  try {
    const token = signToken({ role: 'admin', username: MASTER_USERNAME });
    return res.json({ success: true, token, accessToken: token });
  } catch (error) {
    console.error('[Admin login]', error.message);
    return sendError(res, 500, 'Could not create admin session');
  }
});

/* -------------------- BUYER LOGIN -------------------- */

app.post('/api/buyer/login', async (req, res) => {
  if (!needDb(res)) return;

  const email = str(req.body?.email).toLowerCase();
  const password = str(req.body?.password);
  if (!email || !password) {
    return sendError(res, 400, 'Email and password are required');
  }

  try {
    const [rows] = await pool.execute(
      'SELECT id, email, password_hash, is_active FROM users WHERE email = ? LIMIT 1',
      [email]
    );

    if (!rows.length) return sendError(res, 401, 'Invalid email or password');
    const user = rows[0];

    if (Number(user.is_active) !== 1) {
      return sendError(res, 403, 'This buyer account is inactive');
    }

    if (!await bcrypt.compare(password, user.password_hash)) {
      return sendError(res, 401, 'Invalid email or password');
    }

    const token = signToken({
      role: 'buyer',
      id: Number(user.id),
      email: user.email
    });

    return res.json({
      success: true,
      token,
      accessToken: token,
      user: { id: Number(user.id), email: user.email }
    });
  } catch (error) {
    console.error('[Buyer login]', error.message);
    return sendError(res, 500, 'Could not log in');
  }
});

/* -------------------- BUYER API KEYS -------------------- */

app.post('/api/buyer/generate-key', requireBuyer, async (req, res) => {
  if (!needDb(res)) return;

  const key = createApiKey();
  const hash = hashApiKey(key);
  const prefix = key.slice(0, 12);

  try {
    const [users] = await pool.execute(
      'SELECT id, is_active FROM users WHERE id = ? LIMIT 1',
      [req.buyer.id]
    );

    if (!users.length || Number(users[0].is_active) !== 1) {
      return sendError(res, 403, 'Buyer account is inactive');
    }

    const [existing] = await pool.execute(
      'SELECT id FROM api_keys WHERE user_id = ? AND is_active = 1 LIMIT 1',
      [req.buyer.id]
    );

    if (existing.length) {
      return sendError(res, 409, 'An active key exists. Use rotate-key.');
    }

    await pool.execute(
      `INSERT INTO api_keys
       (user_id, key_hash, key_prefix, is_active, expires_at, created_at)
       VALUES (?, ?, ?, 1, DATE_ADD(UTC_TIMESTAMP(), INTERVAL 365 DAY), UTC_TIMESTAMP())`,
      [req.buyer.id, hash, prefix]
    );

    return res.status(201).json({
      success: true,
      apiKey: key,
      api_key: key,
      key,
      message: 'Save this key securely. It will not be shown again.'
    });
  } catch (error) {
    console.error('[Generate API key]', error.message);
    return sendError(res, 500, 'Could not generate API key');
  }
});

app.post('/api/buyer/rotate-key', requireBuyer, async (req, res) => {
  if (!needDb(res)) return;

  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();

    const key = createApiKey();
    const hash = hashApiKey(key);
    const prefix = key.slice(0, 12);
    const parsedDays = Number(process.env.API_KEY_TTL_DAYS || 365);
    const days = Number.isFinite(parsedDays)
      ? Math.min(3650, Math.max(1, Math.floor(parsedDays)))
      : 365;

    const [users] = await connection.execute(
      'SELECT id, is_active FROM users WHERE id = ? LIMIT 1 FOR UPDATE',
      [req.buyer.id]
    );

    if (!users.length || Number(users[0].is_active) !== 1) {
      await connection.rollback();
      return sendError(res, 403, 'Buyer account is inactive');
    }

    await connection.execute(
      'UPDATE api_keys SET is_active = 0 WHERE user_id = ? AND is_active = 1',
      [req.buyer.id]
    );

    await connection.execute(
      `INSERT INTO api_keys
       (user_id, key_hash, key_prefix, is_active, expires_at, created_at)
       VALUES (?, ?, ?, 1, DATE_ADD(UTC_TIMESTAMP(), INTERVAL ? DAY), UTC_TIMESTAMP())`,
      [req.buyer.id, hash, prefix, days]
    );

    await connection.commit();
    return res.json({
      success: true,
      apiKey: key,
      api_key: key,
      key,
      rotated: true,
      expiresInDays: days
    });
  } catch (error) {
    if (connection) {
      try { await connection.rollback(); } catch {}
    }
    console.error('[Rotate API key]', error.message);
    return sendError(res, 500, 'Could not rotate API key');
  } finally {
    if (connection) connection.release();
  }
});

/* -------------------- ADMIN: BUYER MANAGEMENT -------------------- */

app.get('/api/admin/users', requireAdmin, async (req, res) => {
  if (!needDb(res)) return;

  try {
    const [rows] = await pool.execute(
      `SELECT u.id, u.email, u.is_active, u.created_at, u.updated_at,
       EXISTS (
         SELECT 1 FROM api_keys k
         WHERE k.user_id = u.id AND k.is_active = 1
       ) AS has_active_key
       FROM users u ORDER BY u.id DESC LIMIT 500`
    );

    return res.json({
      success: true,
      users: rows.map(u => ({
        ...u,
        id: Number(u.id),
        is_active: Number(u.is_active) === 1,
        has_active_key: Number(u.has_active_key) === 1
      }))
    });
  } catch (error) {
    console.error('[List buyers]', error.message);
    return sendError(res, 500, 'Could not load buyers');
  }
});

app.post('/api/admin/users', requireAdmin, async (req, res) => {
  if (!needDb(res)) return;

  const email = str(req.body?.email).toLowerCase();
  const password = str(req.body?.password);

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return sendError(res, 400, 'A valid email is required');
  }
  if (password.length < 8 || password.length > 128) {
    return sendError(res, 400, 'Password must be 8–128 characters');
  }

  try {
    const passwordHash = await bcrypt.hash(password, 12);
    const [result] = await pool.execute(
      `INSERT INTO users
       (email, password_hash, is_active, created_at, updated_at)
       VALUES (?, ?, 1, UTC_TIMESTAMP(), UTC_TIMESTAMP())`,
      [email, passwordHash]
    );

    return res.status(201).json({
      success: true,
      user: { id: Number(result.insertId), email, is_active: true }
    });
  } catch (error) {
    if (error.code === 'ER_DUP_ENTRY') {
      return sendError(res, 409, 'Buyer email already exists');
    }
    console.error('[Create buyer]', error.message);
    return sendError(res, 500, 'Could not create buyer');
  }
});

app.patch('/api/admin/users/:id/status', requireAdmin, async (req, res) => {
  if (!needDb(res)) return;

  const id = Number(req.params.id);
  const active = req.body?.is_active;

  if (!Number.isSafeInteger(id) || id < 1) {
    return sendError(res, 400, 'Invalid buyer ID');
  }
  if (typeof active !== 'boolean') {
    return sendError(res, 400, 'is_active must be true or false');
  }

  try {
    const [result] = await pool.execute(
      'UPDATE users SET is_active = ?, updated_at = UTC_TIMESTAMP() WHERE id = ?',
      [active ? 1 : 0, id]
    );
    if (!result.affectedRows) return sendError(res, 404, 'Buyer not found');

    if (!active) {
      await pool.execute(
        'UPDATE api_keys SET is_active = 0 WHERE user_id = ?',
        [id]
      );
    }
    return res.json({ success: true, message: active ? 'Buyer activated' : 'Buyer deactivated' });
  } catch (error) {
    console.error('[Buyer status]', error.message);
    return sendError(res, 500, 'Could not update buyer status');
  }
});

app.post('/api/admin/users/:id/reset-password', requireAdmin, async (req, res) => {
  if (!needDb(res)) return;

  const id = Number(req.params.id);
  const password = str(req.body?.password);
  if (!Number.isSafeInteger(id) || id < 1) return sendError(res, 400, 'Invalid buyer ID');
  if (password.length < 8 || password.length > 128) {
    return sendError(res, 400, 'Password must be 8–128 characters');
  }

  try {
    const hash = await bcrypt.hash(password, 12);
    const [result] = await pool.execute(
      'UPDATE users SET password_hash = ?, updated_at = UTC_TIMESTAMP() WHERE id = ?',
      [hash, id]
    );
    if (!result.affectedRows) return sendError(res, 404, 'Buyer not found');
    return res.json({ success: true, message: 'Buyer password reset successfully' });
  } catch (error) {
    console.error('[Reset password]', error.message);
    return sendError(res, 500, 'Could not reset buyer password');
  }
});

app.delete('/api/admin/users/:id', requireAdmin, async (req, res) => {
  if (!needDb(res)) return;

  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1) return sendError(res, 400, 'Invalid buyer ID');

  try {
    const [result] = await pool.execute(
      'UPDATE users SET is_active = 0, updated_at = UTC_TIMESTAMP() WHERE id = ?',
      [id]
    );
    if (!result.affectedRows) return sendError(res, 404, 'Buyer not found');
    await pool.execute('UPDATE api_keys SET is_active = 0 WHERE user_id = ?', [id]);
    return res.json({ success: true, message: 'Buyer deactivated and API keys disabled' });
  } catch (error) {
    console.error('[Deactivate buyer]', error.message);
    return sendError(res, 500, 'Could not deactivate buyer');
  }
});

app.get('/api/buyer/me', requireBuyer, async (req, res) => {
  if (!needDb(res)) return;

  try {
    const [rows] = await pool.execute(
      'SELECT id, email, is_active, created_at FROM users WHERE id = ? LIMIT 1',
      [req.buyer.id]
    );
    if (!rows.length) return sendError(res, 404, 'Buyer not found');
    return res.json({ success: true, user: rows[0] });
  } catch (error) {
    console.error('[Buyer profile]', error.message);
    return sendError(res, 500, 'Could not load buyer profile');
  }
});

/* -------------------- STOCK / SCHEDULE -------------------- */

app.get('/api/schedule', requireApiKey, async (req, res) => {
  if (!needDb(res)) return;
  try {
    const [rows] = await pool.execute('SELECT * FROM stocks ORDER BY id ASC LIMIT 500');
    return res.json({ success: true, schedule: rows, stocks: rows, recentSpawns: recentEvents });
  } catch (error) {
    console.error('[Schedule]', error.message);
    return sendError(res, 500, 'Could not load schedule');
  }
});

app.get('/api/stocks', requireApiKey, async (req, res) => {
  if (!needDb(res)) return;
  try {
    const [rows] = await pool.execute('SELECT * FROM stocks ORDER BY id ASC LIMIT 500');
    return res.json({ success: true, stocks: rows });
  } catch (error) {
    console.error('[Stocks]', error.message);
    return sendError(res, 500, 'Could not load stocks');
  }
});


/* -------------------- EGG / PET MAP -------------------- */

// GET: Load existing egg/pet mappings
app.get('/api/admin/egg-map', requireAdmin, async (req, res) => {
  if (!needDb(res)) return;

  try {
    const [rows] = await pool.execute(
      'SELECT * FROM egg_pet_map ORDER BY id ASC LIMIT 1000'
    );

    return res.json({
      success: true,
      eggMap: rows,
      items: rows
    });
  } catch (error) {
    console.error('[Egg map read]', error.message);
    return sendError(res, 500, 'Could not load egg map');
  }
});

// POST: Create or bulk-save egg/pet mappings
app.post('/api/admin/egg-map', requireAdmin, async (req, res) => {
  if (!needDb(res)) return;

  const items = req.body?.items || req.body?.eggMap;

  if (!Array.isArray(items) || items.length > 500) {
    return sendError(
      res,
      400,
      'items must be an array of up to 500 entries'
    );
  }

  let connection;

  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();

    for (const item of items) {
      const eggName = str(item.egg_name || item.eggName);
      const petName = str(item.pet_name || item.petName);
      const image = str(item.pet_image_url || item.petImageUrl);
      const tier = str(item.tier);
      const active =
  item.is_active === false ||
  item.is_active === 0 ||
  item.is_active === '0'
    ? 0
    : 1;

      if (!eggName || !petName) {
        throw new Error(
          'Each egg-map item requires egg_name and pet_name'
        );
      }

      await connection.execute(
        `INSERT INTO egg_pet_map
         (egg_name, pet_name, pet_image_url, tier, is_active,
          created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, UTC_TIMESTAMP(), UTC_TIMESTAMP())
         ON DUPLICATE KEY UPDATE
           pet_name = VALUES(pet_name),
           pet_image_url = VALUES(pet_image_url),
           tier = VALUES(tier),
           is_active = VALUES(is_active),
           updated_at = UTC_TIMESTAMP()`,
        [eggName, petName, image || null, tier || null, active]
      );
    }

    await connection.commit();

    return res.json({
      success: true,
      saved: items.length
    });
  } catch (error) {
    if (connection) {
      try {
        await connection.rollback();
      } catch {}
    }

    console.error('[Egg map save]', error.message);

    return sendError(
      res,
      400,
      'Could not save egg map. Check schema and item fields.'
    );
  } finally {
    if (connection) connection.release();
  }
});

// PUT: Edit one existing egg/pet mapping by its database ID
app.put('/api/admin/egg-map/:id', requireAdmin, async (req, res) => {
  if (!needDb(res)) return;

  const id = Number(req.params.id);

  if (!Number.isSafeInteger(id) || id < 1) {
    return sendError(res, 400, 'Invalid mapping ID');
  }

  const body = req.body || {};

  const eggName = str(body.egg_name || body.eggName);
  const petName = str(body.pet_name || body.petName);
  const image = str(body.pet_image_url || body.petImageUrl);
  const tier = str(body.tier);

  const active =
    body.is_active === false ||
    body.is_active === 0 ||
    body.is_active === '0'
      ? 0
      : 1;

  if (!eggName || !petName) {
    return sendError(
      res,
      400,
      'egg_name and pet_name are required'
    );
  }

  try {
    const [existing] = await pool.execute(
      'SELECT id FROM egg_pet_map WHERE id = ? LIMIT 1',
      [id]
    );

    if (!existing.length) {
      return sendError(res, 404, 'Egg mapping not found');
    }

    await pool.execute(
      `UPDATE egg_pet_map
       SET egg_name = ?,
           pet_name = ?,
           pet_image_url = ?,
           tier = ?,
           is_active = ?,
           updated_at = UTC_TIMESTAMP()
       WHERE id = ?`,
      [
        eggName,
        petName,
        image || null,
        tier || null,
        active,
        id
      ]
    );

    return res.json({
      success: true,
      updated: 1,
      id
    });
  } catch (error) {
    if (error.code === 'ER_DUP_ENTRY') {
      return sendError(
        res,
        409,
        'An egg mapping with this egg name already exists'
      );
    }

    console.error('[Egg map update]', error.message);

    return sendError(res, 500, 'Could not update egg mapping');
  }
});

/* -------------------- END EGG / PET MAP -------------------- */


/* -------------------- DISCORD WEBHOOK -------------------- */

app.get('/api/bot-webhook', (req, res) => {
  res.json({
    success: true,
    endpoint: '/api/bot-webhook',
    methodRequired: 'POST'
  });
});

/* ==================== DISCORD BOT (embedded) ====================
 * [DISCORD MERGE] The Discord client now runs INSIDE this backend, so a
 * spawn goes Discord -> backend (in-process publishSpawn) -> SSE, with no
 * separate Wispbyte bot and no webhook HTTP hop. This is what removes the
 * ~60s end-to-end delay (the slow hop was the free bot host + webhook).
 * Parser is ported verbatim from the old steal-egg-bot so SenZ V2 messages
 * are parsed identically. Requires discord.js + DISCORD_BOT_TOKEN.
 * Stop the old Wispbyte bot after deploying this (dedup also guards).
 */

function discordClean(value) {
  return String(value ?? '')
    .replace(/<a?:\w+:\d+>/g, ' ')
    .replace(/<@!?\d+>|<@&\d+>|<#\d+>/g, ' ')
    .replace(/<https?:\/\/[^ >]+>/gi, ' ')
    .replace(/\r\n?/g, '\n')
    .split('\n')
    .map(line => line
      .replace(/\[([^\]]+)\]\(https?:\/\/[^)]+\)/g, '$1')
      .replace(/^\s*>\s?/g, '')
      .replace(/^\s*[-•]\s*/, '')
      .replace(/\*\*/g, '')
      .replace(/__/g, '')
      .replace(/`/g, '')
      .replace(/[\u200B-\u200D\uFEFF]/g, '')
      .trim()
    )
    .filter(Boolean)
    .join('\n')
    .trim();
}

function discordAddText(lines, value) {
  if (value === undefined || value === null) return;
  if (Array.isArray(value)) {
    for (const item of value) discordAddText(lines, item);
    return;
  }
  if (typeof value === 'object') {
    if (value.name) discordAddText(lines, value.name);
    if (value.value) discordAddText(lines, value.value);
    if (value.title) discordAddText(lines, value.title);
    if (value.description) discordAddText(lines, value.description);
    return;
  }
  const text = discordClean(value);
  if (text) lines.push(text);
}

function discordGetMessageText(message) {
  const lines = [];
  discordAddText(lines, message.content);
  for (const embed of message.embeds ?? []) {
    discordAddText(lines, embed.title);
    discordAddText(lines, embed.description);
    discordAddText(lines, embed.author?.name);
    discordAddText(lines, embed.footer?.text);
    for (const field of embed.fields ?? []) {
      if (field.name && field.value !== undefined && field.value !== null) {
        discordAddText(lines, `${field.name}: ${field.value}`);
      } else {
        if (field.name) discordAddText(lines, field.name);
        if (field.value) discordAddText(lines, field.value);
      }
    }
  }
  return lines.join('\n').trim();
}

function discordNormalizeFieldLabel(value) {
  return discordClean(value)
    .replace(/[*_`]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

function discordValidValue(value) {
  return Boolean(value) &&
    !/^(unknown|none|n\/a|na|yes|no|true|false|spawned|egg spawned|successfully|not reported)$/i
      .test(String(value).trim());
}

function discordFindEmbedFieldValue(message, labels) {
  const wanted = new Set(labels.map(discordNormalizeFieldLabel));
  for (const embed of message.embeds ?? []) {
    for (const field of embed.fields ?? []) {
      if (!wanted.has(discordNormalizeFieldLabel(field.name))) continue;
      const value = discordClean(field.value).replace(/\n/g, ' ').trim();
      if (discordValidValue(value)) return value;
    }
  }
  return '';
}

function discordFindLabelValue(text, labels) {
  const escaped = labels.map(label =>
    label.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  );
  const pattern = new RegExp(
    '^\\s*[^A-Za-z0-9\\n]*?(?:' + escaped.join('|') +
    ')\\s*[:：\\-–—]\\s*(.*?)\\s*$',
    'im'
  );
  const match = String(text || '').match(pattern);
  return match ? discordClean(match[1]).replace(/\n/g, ' ').trim() : '';
}

function discordFindSpawnLabel(message, text, labels) {
  return discordFindEmbedFieldValue(message, labels) ||
    discordFindLabelValue(text, labels);
}

const DISCORD_TIERS = ['Secret', 'Divine', 'Eternal'];

function discordFindTier(text) {
  const labeled = discordFindLabelValue(text, ['Tier', 'Rarity']);
  if (labeled) {
    const match = DISCORD_TIERS.find(
      tier => tier.toLowerCase() === labeled.toLowerCase()
    );
    if (match) return match;
  }
  // Tier heading is NOT anchored to line start — an emoji/prefix title
  // (e.g. "🥚 Divine Egg Spawned!!") still matches.
  const heading = String(text || '').match(
    /\b(Secret|Divine|Eternal)\s+Egg\s+(?:Spawned|Spawn)\b/i
  );
  if (heading) {
    return DISCORD_TIERS.find(
      tier => tier.toLowerCase() === heading[1].toLowerCase()
    ) || 'Unknown';
  }
  const standalone = String(text || '').match(
    /^\s*(Secret|Divine|Eternal)\s*$/im
  );
  if (standalone) {
    return DISCORD_TIERS.find(
      tier => tier.toLowerCase() === standalone[1].toLowerCase()
    ) || 'Unknown';
  }
  return 'Unknown';
}

function discordFindEggName(message, text) {
  const labeled = discordFindSpawnLabel(message, text, [
    'Egg Name', 'Spawned Egg', 'Egg Item', 'Egg',
  ]);
  if (discordValidValue(labeled)) return labeled;
  const heading = String(text || '').match(
    /^\s*(?:(?:Secret|Divine|Eternal)\s+)?Egg\s+(?:Spawned|Spawn)\s*[:：\-–—]\s*(.+?)\s*$/im
  );
  if (heading && discordValidValue(discordClean(heading[1]))) {
    return discordClean(heading[1]).replace(/\n/g, ' ');
  }
  return '';
}

function discordFindPetName(message, text, eggName) {
  const labeled = discordFindSpawnLabel(message, text, [
    'Pet Name', 'Spawned Pet', 'Creature Name', 'Creature', 'Pet',
  ]);
  return discordValidValue(labeled) ? labeled : eggName;
}

function discordResolveSpawnLocation(value, rawText) {
  const supplied = discordClean(value);
  if (!supplied ||
      /^(unknown|none|n\/?a|na|not reported|location not reported|biome not reported)$/i.test(supplied)) {
    return 'Unknown';
  }
  const key = supplied.toLowerCase().replace(/[^a-z0-9]/g, '');
  if (key.includes('graveyard')) return 'Graveyard';
  if (key.includes('hauntedswamp')) return 'Haunted Swamp';
  if (key.includes('abandonedmanor')) return 'Abandoned Manor';
  const zoneMap = { '1': 'Graveyard', '2': 'Haunted Swamp', '3': 'Abandoned Manor' };
  const zoneMatch = key.match(
    /^(?:(?:halloweendimension|halloweenzone|dimensionzone|dimension|zone|area))?([123])$/
  );
  const hasEventContext =
    /halloween|dimension|graveyard|haunted swamp|abandoned manor/i.test(rawText || '');
  if (zoneMatch && hasEventContext) {
    return zoneMap[zoneMatch[1]] || 'Unknown';
  }
  return supplied;
}

function discordParseAgeMs(value) {
  const text = discordClean(value).toLowerCase();
  if (!text) return null;
  if (/^(now|just now|a moment ago|less than a minute ago)$/.test(text)) return 0;
  const match = text.match(
    /\b(\d+)\s*(seconds?|secs?|minutes?|mins?|hours?|hrs?|days?)\s*(?:ago)?\b/i
  );
  if (!match) return null;
  const amount = Number(match[1]);
  const unit = match[2].toLowerCase();
  if (/^sec/.test(unit)) return amount * 1000;
  if (/^min/.test(unit)) return amount * 60 * 1000;
  if (/^h/.test(unit)) return amount * 60 * 60 * 1000;
  if (/^d/.test(unit)) return amount * 24 * 60 * 60 * 1000;
  return null;
}

function discordIsSetupOrNonSpawnMessage(text) {
  return /\b(?:now activated here|automatically disabled for this server|set up to receive|setup complete|save configuration|configuration saved|reactivate them|verification qualifications|missing \d+ criteria)\b/i.test(text);
}

function discordParseSpawnMessage(message) {
  const text = discordGetMessageText(message);
  if (!text) return null;
  if (discordIsSetupOrNonSpawnMessage(text)) {
    console.log(`[SKIPPED] Setup/configuration message, not a spawn. messageId=${message.id}`);
    return null;
  }
  const hasSpawnContext =
    /\b(?:spawned|spawn)\b/i.test(text) &&
    /\begg\b/i.test(text);
  if (!hasSpawnContext) {
    console.log(`[SKIPPED] No spawn context (needs 'spawn' + 'egg'). messageId=${message.id} text=${JSON.stringify(text.slice(0, 200))}`);
    return null;
  }
  const tier = discordFindTier(text);
  if (!DISCORD_TIERS.includes(tier)) {
    console.log(`[SKIPPED] No supported Secret/Divine/Eternal tier. messageId=${message.id} text=${JSON.stringify(text.slice(0, 200))}`);
    return null;
  }
  let eggName = discordFindEggName(message, text);
  const explicitPetName = discordFindSpawnLabel(message, text, [
    'Pet Name', 'Spawned Pet', 'Creature Name', 'Creature', 'Pet',
  ]);
  if (!eggName && discordValidValue(explicitPetName)) {
    eggName = explicitPetName;
  }
  if (!eggName) {
    console.log(`[SKIPPED] Egg/pet name missing. messageId=${message.id} text=${JSON.stringify(text.slice(0, 200))}`);
    return null;
  }
  const petName = discordFindPetName(message, text, eggName);
  const extractedLocation = discordFindSpawnLabel(message, text, [
    'Location', 'Biome', 'Area', 'Spawn Location', 'Spawned In',
    'Current Location', 'Current Biome', 'Biome Name', 'Location Name',
    'Map', 'Region', 'Zone', 'Zone Name', 'Spawn Zone',
    'Dimension Zone', 'Halloween Zone',
  ]);
  const location = discordResolveSpawnLocation(extractedLocation, text);
  const spawned = discordFindSpawnLabel(message, text, [
    'Spawned At', 'Spawned Ago', 'Spawned', 'Time Since Spawn',
    'Spawn Age', 'Spawn Time', 'Time',
  ]) || 'Unknown';
  const messageTimestamp = message.createdAt instanceof Date
    ? message.createdAt.toISOString()
    : new Date().toISOString();
  // [FIX 2026-12-06] Spawn time = Discord <t:...> timestamp, seedha.
  // Pehle bot "Spawned: 5 minutes ago" text ko parse karke message time se
  // ghata kar spawn time nikaalta tha — lekin wo text round hota hai aur
  // message aksar spawn ke ~1 min baad post hota hai, isliye overlay ka
  // timer Discord se ~1 min peeche rehta tha (Discord 5m ago, overlay 4m ago).
  // <t:1796495105:R> me spawn ka EXACT Unix time hota hai — use seedha lo.
  // Agar <t:...> na mile to purana tareeka (age parse / message time) fallback.
  const discordTs = (spawned && spawned.match(/<t:(\d{9,12})(?::[tTdDfFR])?>/)) ||
                    text.match(/<t:(\d{9,12})(?::[tTdDfFR])?>/);
  let spawnTimeMs;
  if (discordTs) {
    spawnTimeMs = Number(discordTs[1]) * 1000;
  } else {
    const ageMs = discordParseAgeMs(spawned);
    spawnTimeMs = ageMs === null
      ? Date.parse(messageTimestamp)
      : Date.parse(messageTimestamp) - ageMs;
  }
  const spawnTimestamp = new Date(spawnTimeMs).toISOString();
  return {
    type: 'SPAWN',
    tier,
    egg: eggName,
    eggName,
    petName,
    location,
    biome: location,
    spawned,
    timestamp: spawnTimestamp,
    spawnedAt: spawnTimestamp,
    messageTimestamp,
    time: spawnTimeMs,
    rawMessage: text,
    source: 'Discord',
    messageId: message.id,
    channelId: message.channelId,
  };
}

function discordParseWorldEventMessage(message) {
  const text = discordGetMessageText(message);
  if (!text) return null;
  const kind = /butterfly\s*bloom/i.test(text)
    ? 'butterfly'
    : (/tidal\s*surge/i.test(text) ? 'tidal' : null);
  if (!kind) return null;
  // [FIX 2026-12-06] World event ka time bhi <t:...> se lo (spawn jaisa,
  // Wispbyte bot jaisa). Pehle message time use hota tha — message late
  // post ho to TIDAL SURGE card ka timer bhi ~1 min peeche rehta tha.
  const discordTs = text.match(/<t:(\d{9,12})(?::[tTdDfFR])?>/);
  const eventTimeMs = discordTs
    ? Number(discordTs[1]) * 1000
    : (message.createdTimestamp || Date.now());
  const eventTimestamp = new Date(eventTimeMs).toISOString();
  return {
    type: 'WORLD_EVENT',
    kind,
    name: kind === 'butterfly' ? 'BUTTERFLY BLOOM' : 'TIDAL SURGE',
    content: text,
    rawMessage: text,
    description: text,
    timestamp: eventTimestamp,
    spawnedAt: eventTimestamp,
    time: eventTimeMs,
    source: 'Discord',
    messageId: message.id,
    channelId: message.channelId,
  };
}

// Background DB persistence for the embedded bot (fire-and-forget). Same
// inserts the webhook handler does — the overlay already has the spawn,
// the DB is only for /api/schedule + dedup across restarts.
async function persistSpawnInBackground(messageId, tier, eggName, petName, location, spawnTimeMs) {
  if (!pool || !databaseConnected) return;
  const sqlDateTime = date => date.toISOString().slice(0, 19).replace('T', ' ');
  const spawnDate = new Date(spawnTimeMs || Date.now());
  const spawnedAt = sqlDateTime(spawnDate);
  const expiresAt = sqlDateTime(new Date(spawnDate.getTime() + 300 * 1000));
  try {
    if (messageId) {
      try {
        await pool.execute(
          'INSERT INTO processed_messages (message_id, processed_at) VALUES (?, UTC_TIMESTAMP())',
          [messageId]
        );
      } catch (e) {
        if (e.code !== 'ER_DUP_ENTRY') console.error('[Webhook dedup bg]', e.message);
      }
    }
    try {
      await pool.execute(
        `INSERT INTO stocks
         (tier, egg_name, pet_name, pet_image_url, location_name,
          spawned_at, expires_at, source_message_id,
          created_at, updated_at)
         VALUES (?, ?, ?, NULL, ?, ?, ?, ?, UTC_TIMESTAMP(), UTC_TIMESTAMP())`,
        [tier, eggName, petName || null, location || null, spawnedAt, expiresAt, messageId || null]
      );
    } catch (e) {
      if (e.code !== 'ER_DUP_ENTRY') console.error('[Stock persistence bg]', e.message);
    }
  } catch (e) {
    console.error('[Webhook bg persist]', e.message);
  }
}

function persistDedupInBackground(messageId) {
  if (!messageId || !pool || !databaseConnected) return;
  pool.execute(
    'INSERT INTO processed_messages (message_id, processed_at) VALUES (?, UTC_TIMESTAMP())',
    [messageId]
  ).catch(e => { if (e.code !== 'ER_DUP_ENTRY') console.error('[Webhook dedup bg]', e.message); });
}

let discordClient = null;

// [FIX 2026-12-06] Multi-embed (Wispbyte bot jaisa): ek Discord message me
// kayi spawns ho sakte hain (Aurora Stag + Cosmic Dragon, embeds=2). Virtual
// message ek embed ko lapet ta hai taaki parser bina badle har embed par chale.
function discordMakeVirtualMessage(message, embed) {
  return {
    id: message.id,
    channelId: message.channelId,
    author: message.author,
    content: message.content,
    embeds: [embed],
    createdTimestamp: message.createdTimestamp,
    createdAt: message.createdAt,
  };
}

async function handleDiscordMessage(message) {
  try {
    if (!DISCORD_ALLOWED_CHANNEL_IDS.has(message.channelId)) return;
    if (message.author?.id === discordClient?.user?.id) return;
    const messageId = message.id;
    if (messageId && seenMessageIds.has(messageId)) return; // duplicate

    console.log(
      `[MESSAGE RECEIVED] channel=${message.channelId} ` +
      `author=${message.author?.tag ?? 'unknown'} ` +
      `bot=${message.author?.bot ?? false} ` +
      `embeds=${message.embeds?.length ?? 0}`
    );

    const worldPayload = discordParseWorldEventMessage(message);
    if (worldPayload) {
      const worldEvent = publishWorldEvent(worldPayload.kind, worldPayload.content, worldPayload);
      if (messageId) {
        seenMessageIds.add(messageId);
        if (seenMessageIds.size > 5000) seenMessageIds.delete(seenMessageIds.values().next().value);
      }
      const totalMs = Date.now() - (message.createdTimestamp || Date.now());
      console.log(`[DISCORD FAST] WORLD_EVENT ${worldEvent.name} broadcast in ${totalMs}ms | messageId=${messageId}`);
      persistDedupInBackground(messageId);
      return;
    }

    // [FIX 2026-12-06] Parse EVERY embed (Wispbyte bot jaisa) — ek message
    // me kayi spawns ho sakte hain. Pehle sirf pehla embed parse hota tha,
    // isliye 2nd/3rd spawn (Cosmic Dragon) silently drop ho jata tha.
    const embeds = message.embeds ?? [];
    const spawns = [];
    if (embeds.length === 0) {
      const single = discordParseSpawnMessage(message);
      if (single) spawns.push(single);
    } else {
      for (let i = 0; i < embeds.length; i++) {
        const single = discordParseSpawnMessage(discordMakeVirtualMessage(message, embeds[i]));
        if (single) {
          single._embedIndex = i;
          spawns.push(single);
        }
      }
    }
    if (spawns.length === 0) {
      console.log(`[SKIPPED] No valid Secret/Divine/Eternal spawn alert detected. messageId=${messageId}`);
      return;
    }
    // Ek message ke kayi spawns ko alag messageId do (":index" suffix),
    // warna backend dedup 2nd+ ko duplicate samajh kar rok dega.
    const multi = spawns.length > 1;
    for (const payload of spawns) {
      if (multi) payload.messageId = `${messageId}:${payload._embedIndex}`;
      delete payload._embedIndex;
      // Dedup: pehle se processed hai to skip karo (har spawn ke liye).
      if (seenMessageIds.has(payload.messageId)) continue;

      console.log(
        `[SPAWN DETECTED] Tier=${payload.tier} | Egg=${payload.eggName} | ` +
        `Pet=${payload.petName} | Location=${payload.location} | Spawned=${payload.spawned}`
      );

      seenMessageIds.add(payload.messageId);
      if (seenMessageIds.size > 5000) seenMessageIds.delete(seenMessageIds.values().next().value);

      const gatewayMs = Date.now() - (message.createdTimestamp || Date.now());
      const result = publishSpawn({
        tier: payload.tier,
        eggName: payload.eggName,
        petName: payload.petName,
        location: payload.location,
        spawned: payload.spawned,
        time: payload.spawnedAt || payload.time
      });
      if (!result.ok) {
        seenMessageIds.delete(payload.messageId);
        console.error('[DISCORD] publishSpawn failed:', result.error);
        continue;
      }
      const totalMs = Date.now() - (message.createdTimestamp || Date.now());
      console.log(
        `[DISCORD FAST] ${result.event.tier} ${result.event.eggName} broadcast in ${totalMs}ms ` +
        `(gateway ${gatewayMs}ms) | messageId=${payload.messageId}`
      );
      persistSpawnInBackground(
        payload.messageId,
        result.event.tier,
        result.event.eggName,
        result.event.petName,
        result.event.location,
        payload.time
      );
    }
    return;
  } catch (error) {
    console.error('[DISCORD HANDLER ERROR]', error.message);
  }
}

async function startDiscordClient() {
  if (!DISCORD_BOT_TOKEN) {
    console.log('[Discord] DISCORD_BOT_TOKEN not set — embedded Discord bot disabled (webhook mode only).');
    return;
  }
  if (!DiscordClient) {
    console.log('[Discord] discord.js not installed — run `npm install discord.js` to enable the embedded bot.');
    return;
  }
  discordClient = new DiscordClient({
    intents: [
      DiscordGatewayIntentBits.Guilds,
      DiscordGatewayIntentBits.GuildMessages,
      DiscordGatewayIntentBits.MessageContent,
    ],
    partials: [DiscordPartials.Channel, DiscordPartials.Message],
  });

  discordClient.once('ready', async () => {
    console.log(`[Discord] Logged in as ${discordClient.user.tag}`);
    console.log('[Discord] Watching allowed channel IDs:', [...DISCORD_ALLOWED_CHANNEL_IDS].join(', '));
    console.log('[Discord] Embedded mode — spawns go straight to SSE (no webhook hop).');
    // Startup catch-up: reprocess the last 50 messages so downtime spawns
    // are not lost. Dedup (seenMessageIds, preloaded from DB) makes it safe.
    // [FIX 2026-12-06] Sirf last 60 min (Wispbyte bot jaisa) — ghante purane
    // spawns box ko flood karke recent spawns ko push out kar dete hain.
    for (const channelId of DISCORD_ALLOWED_CHANNEL_IDS) {
      try {
        const channel = await discordClient.channels.fetch(channelId);
        if (!channel || !channel.isTextBased || !channel.isTextBased()) continue;
        const fetched = await channel.messages.fetch({ limit: 50 });
        const sorted = [...fetched.values()].sort((a, b) => a.createdTimestamp - b.createdTimestamp);
        const cutoff = Date.now() - DISCORD_CATCHUP_MAX_AGE_MS;
        let skippedStale = 0;
        for (const msg of sorted) {
          if ((msg.createdTimestamp || 0) < cutoff) { skippedStale++; continue; }
          await handleDiscordMessage(msg);
        }
        console.log(`[Discord CATCH-UP] Processed ${sorted.length - skippedStale} recent messages from ${channelId} (skipped ${skippedStale} older than 60m)`);
      } catch (error) {
        console.error(`[Discord CATCH-UP] Failed for channel ${channelId}:`, error.message);
      }
    }
  });

  discordClient.on('messageCreate', handleDiscordMessage);
  discordClient.on('error', error => {
    console.error('[DISCORD CLIENT ERROR]', error.message);
  });

  try {
    await discordClient.login(DISCORD_BOT_TOKEN);
  } catch (error) {
    console.error('[DISCORD LOGIN FAILED] Check DISCORD_BOT_TOKEN.');
    console.error(error.message);
    discordClient = null;
  }
}

/* ==================== WEBHOOK ==================== */

app.post('/api/bot-webhook', async (req, res) => {
  // [SPEED FIX] Time the webhook so we can see the broadcast latency in logs.
  const webhookAt = Date.now();
  if (!WEBHOOK_SECRET) {
    return sendError(res, 503, 'Webhook secret is not configured');
  }

  const supplied =
    str(req.headers['x-webhook-secret']) ||
    str(req.headers['x-api-key']) ||
    str(req.query.secret);

  if (!safeEqual(supplied, WEBHOOK_SECRET)) {
    return sendError(res, 401, 'Invalid webhook secret');
  }

  const body = req.body || {};
  const payload =
    body.data && typeof body.data === 'object' ? body.data : body;

  const messageId = str(
    payload.messageId ||
    payload.message_id ||
    body.messageId ||
    body.message_id ||
    body.id
  );

  if (messageId && seenMessageIds.has(messageId)) {
    return res.json({ success: true, duplicate: true });
  }

  // [SPEED FIX] No blocking DB dedup insert here anymore. Dedup is done
  // in-memory (seenMessageIds, preloaded from DB on startup) — the DB
  // insert now happens in the background AFTER the SSE broadcast, so the
  // overlay is not delayed by a DB round-trip.
  // WORLD_EVENT_PATCH_V1 — world events ko tier/eggName wale check se pehle pakdo
  // [FIX] Pehle check karo ki payload me valid tier+egg hai ya nahi. Agar hai
  // to ye SPAWN hai, world event nahi — chahe uske text me "butterfly bloom"
  // ya "tidal surge" word ho. Pehle ye check text par chalta tha, isliye koi
  // spawn jiske message me world-event ka naam ho, spawn ki jagah world event
  // banke kho jata tha aur box me nahi dikhta tha.
  {
    const hasSpawnTierEgg = normalizeTier(payload.tier || payload.rarity) &&
      str(payload.eggName || payload.egg_name || payload.egg);
    if (!hasSpawnTierEgg) {
      const worldTextParts = [];
      const wt = payload.content || payload.rawMessage || payload.text || payload.description || payload.message;
      if (typeof wt === 'string' && wt) worldTextParts.push(wt);
      const embList = payload.embeds || body.embeds;
      if (Array.isArray(embList)) {
        for (const emb of embList) {
          if (!emb) continue;
          if (typeof emb.title === 'string' && emb.title) worldTextParts.push(emb.title);
          if (typeof emb.description === 'string' && emb.description) worldTextParts.push(emb.description);
          if (Array.isArray(emb.fields)) for (const f of emb.fields) if (f && typeof f.value === 'string') worldTextParts.push((f.name || '') + ': ' + f.value);
        }
      }
      const worldText = worldTextParts.join('\n');
      const worldKind = /butterfly\s*bloom/i.test(worldText) ? 'butterfly' : (/tidal\s*surge/i.test(worldText) ? 'tidal' : null);
      if (worldKind) {
        const worldEvent = publishWorldEvent(worldKind, worldText, payload);
        if (messageId) {
          seenMessageIds.add(messageId);
          if (seenMessageIds.size > 5000) seenMessageIds.delete(seenMessageIds.values().next().value);
        }
        console.log(`[WEBHOOK FAST] WORLD_EVENT ${worldEvent.name} broadcast in ${Date.now() - webhookAt}ms`);
        res.json({ success: true, event: worldEvent });
        // Background dedup persistence (fire-and-forget).
        if (messageId && pool && databaseConnected) {
          pool.execute(
            'INSERT INTO processed_messages (message_id, processed_at) VALUES (?, UTC_TIMESTAMP())',
            [messageId]
          ).catch(e => { if (e.code !== 'ER_DUP_ENTRY') console.error('[Webhook dedup bg]', e.message); });
        }
        return;
      }
    }
  }
  // STOCK_PERSISTENCE_PATCH_V1
  const stockTier = normalizeTier(payload.tier || payload.rarity);
  const stockEggName = str(
    payload.eggName || payload.egg_name || payload.egg
  );

  if (!stockTier || !stockEggName) {
    return sendError(
      res,
      400,
      'Supported tier and eggName are required'
    );
  }

  const suppliedTime =
    payload.time || payload.timestamp || payload.spawnedAt;

  const parsedSpawnTime = suppliedTime
    ? new Date(suppliedTime)
    : new Date();

  const spawnDate = Number.isNaN(parsedSpawnTime.getTime())
    ? new Date()
    : parsedSpawnTime;

  const sqlDateTime = date =>
    date.toISOString().slice(0, 19).replace('T', ' ');

  const spawnedAt = sqlDateTime(spawnDate);
  const expiresAt = sqlDateTime(
    new Date(spawnDate.getTime() + 300 * 1000)
  );

  // [SPEED FIX] Reserve the messageId in-memory NOW (sync, before any
  // await) so a concurrent duplicate webhook can't slip through.
  if (messageId) {
    seenMessageIds.add(messageId);
    if (seenMessageIds.size > 5000) {
      seenMessageIds.delete(seenMessageIds.values().next().value);
    }
  }

  // 1) BROADCAST FIRST — the overlay gets the spawn immediately, without
  // waiting for any DB round-trip.
  const result = publishSpawn({
    tier: payload.tier || payload.rarity,
    eggName: payload.eggName || payload.egg_name || payload.egg,
    petName: payload.petName || payload.pet_name || payload.pet,
    location:
      payload.location ||
      payload.spawnLocation ||
      payload.spawn_location,
    spawned:
      payload.spawned ||
      payload.spawnedLabel ||
      payload.spawned_label,
    time:
      payload.time ||
      payload.timestamp ||
      payload.spawnedAt
  });

  if (!result.ok) {
    if (messageId) seenMessageIds.delete(messageId);
    return sendError(res, 400, result.error);
  }

  console.log(
    `[WEBHOOK FAST] ${result.event.tier} ${result.event.eggName} ` +
    `broadcast in ${Date.now() - webhookAt}ms | messageId=${messageId || '-'}`
  );

  // 2) Respond immediately — don't wait for DB.
  res.json({ success: true, event: result.event });

  // 3) DB persistence in the background (fire-and-forget). The overlay
  // already has the spawn; the DB is only for /api/schedule + dedup
  // across restarts. Errors are logged, never fatal to the spawn.
  (async () => {
    if (!pool || !databaseConnected) return;
    try {
      if (messageId) {
        try {
          await pool.execute(
            'INSERT INTO processed_messages (message_id, processed_at) VALUES (?, UTC_TIMESTAMP())',
            [messageId]
          );
        } catch (e) {
          // ER_DUP_ENTRY just means another instance already recorded it;
          // the spawn was already broadcast, so ignore it.
          if (e.code !== 'ER_DUP_ENTRY') console.error('[Webhook dedup bg]', e.message);
        }
      }
      try {
        await pool.execute(
          `INSERT INTO stocks
           (tier, egg_name, pet_name, pet_image_url, location_name,
            spawned_at, expires_at, source_message_id,
            created_at, updated_at)
           VALUES (?, ?, ?, NULL, ?, ?, ?, ?, UTC_TIMESTAMP(), UTC_TIMESTAMP())`,
          [
            stockTier,
            stockEggName,
            str(payload.petName || payload.pet_name || payload.pet) || null,
            str(
              payload.location ||
              payload.spawnLocation ||
              payload.spawn_location
            ) || null,
            spawnedAt,
            expiresAt,
            messageId || null
          ]
        );
      } catch (e) {
        if (e.code !== 'ER_DUP_ENTRY') console.error('[Stock persistence bg]', e.message);
      }
    } catch (e) {
      console.error('[Webhook bg persist]', e.message);
    }
  })();
});


/* -------------------- CONFIG / SPAWN EVENTS -------------------- */


app.get('/api/config', (req, res) => {
  res.json({
    success: true,
    service: 'steal-egg-saas-backend',
    discordChannelConfigured: Boolean(DISCORD_CHANNEL_ID),
    supportedTiers: ['Secret', 'Divine', 'Eternal']
  });
});

app.get('/api/spawn-events', requireApiKey, (req, res) => {
  res.json({
    success: true,
    events: recentEvents,
    lastWebhookAt,
    lastMessage
  });
});

/* -------------------- SERVER-SENT EVENTS -------------------- */

app.get('/events', async (req, res) => {
  if (!needDb(res)) return;

  const apiKey = str(req.query.apiKey);
  if (!apiKey) return sendError(res, 401, 'API key required');

  try {
    const record = await findValidApiKey(apiKey);
    if (!record) return sendError(res, 401, 'Invalid or inactive API key');
  } catch (error) {
    console.error('[SSE auth]', error.message);
    return sendError(res, 500, 'Could not authenticate event stream');
  }

  res.status(200);
  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();
  res.write('retry: 3000\n\n');

  for (const event of recentEvents) {
    res.write(`data: ${JSON.stringify(event)}\n\n`);
  }

  CLIENTS.add(res);

  const heartbeat = setInterval(() => {
    try {
      res.write(`: heartbeat ${Date.now()}\n\n`);
    } catch {
      clearInterval(heartbeat);
      CLIENTS.delete(res);
    }
  }, HEARTBEAT_MS);

  req.on('close', () => {
    clearInterval(heartbeat);
    CLIENTS.delete(res);
  });
});

/* -------------------- STATIC PAGES -------------------- */

app.use(express.static(PUBLIC_DIR, {
  extensions: ['html'],
  index: 'index.html',
  fallthrough: true,
  maxAge: process.env.NODE_ENV === 'production' ? '1h' : 0
}));

const pageRoutes = {
  '/': 'index.html',
  '/login': 'generator.html',
  '/get-key': 'generator.html',
  '/generator': 'generator.html',
  '/master': 'master.html',
  '/admin': 'admin.html'
};

for (const [route, filename] of Object.entries(pageRoutes)) {
  app.get(route, (req, res, next) => {
    const file = path.join(PUBLIC_DIR, filename);
    if (fs.existsSync(file)) return res.sendFile(file);
    next();
  });
}

/* -------------------- 404 / ERROR HANDLING -------------------- */

app.use((req, res) => {
  if (req.path.startsWith('/api/') || req.path === '/events') {
    return sendError(res, 404, 'Endpoint not found');
  }

  const file = path.join(PUBLIC_DIR, '404.html');
  if (fs.existsSync(file)) return res.status(404).sendFile(file);
  return res.status(404).send('404 - Not Found');
});

app.use((error, req, res, next) => {
  console.error('[Unhandled request error]', error.message || error);
  if (res.headersSent) return next(error);

  if (req.path.startsWith('/api/') || req.path === '/events') {
    return sendError(res, 500, 'Internal server error');
  }

  const file = path.join(PUBLIC_DIR, '500.html');
  if (fs.existsSync(file)) return res.status(500).sendFile(file);
  return res.status(500).send('500 - Internal Server Error');
});

/* -------------------- STARTUP / SHUTDOWN -------------------- */

async function start() {
  try {
    // [FIX] Load recent spawn events from disk BEFORE listening. Previously
    // loadSpawnEvents() was defined but never called, so spawn-events.json
    // was written on every spawn but never read back — after a restart
    // recentEvents started empty and new SSE clients got no replay.
    loadSpawnEvents();
    console.log(`[Spawn store] Loaded ${recentEvents.length} recent events`);

    pool = createDatabasePool();

    if (pool) {
      await checkDatabase();
      console.log(`[Database] Connected: ${databaseConnected}`);
      await preloadSeenMessageIds();
    }

    const server = app.listen(PORT, '0.0.0.0', () => {
      console.log(`[Backend] Listening on port ${PORT}`);
      console.log(`[Backend] Node ${process.version}`);
      console.log(`[Backend] Public directory: ${PUBLIC_DIR}`);
      console.log(`[Backend] Database connected: ${databaseConnected}`);

      if (JWT_SECRET.length < 32) {
        console.warn('[Security] Configure JWT_SECRET with 32+ characters');
      }
      if (!MASTER_USERNAME || !MASTER_PASSWORD) {
        console.warn('[Security] Configure MASTER_USERNAME and MASTER_PASSWORD');
      }
      if (!WEBHOOK_SECRET) {
        console.warn('[Security] WEBHOOK_SECRET is not configured');
      }
    });

    // [DISCORD MERGE] Start the embedded Discord bot (if configured). It
    // runs alongside the HTTP server; a Discord login failure does NOT
    // stop the backend (webhook mode still works).
    startDiscordClient().catch(error => {
      console.error('[Discord] Failed to start:', error.message);
    });

    function shutdown(signal) {
      console.log(`[Backend] ${signal} received`);

      for (const client of CLIENTS) {
        try { client.end(); } catch {}
      }
      CLIENTS.clear();

      server.close(async () => {
        try {
          if (pool) await pool.end();
        } catch (error) {
          console.error('[Database shutdown]', error.message);
        }
        process.exit(0);
      });

      setTimeout(() => process.exit(1), 10000).unref();
    }

    process.on('SIGTERM', () => shutdown('SIGTERM'));
    process.on('SIGINT', () => shutdown('SIGINT'));
  } catch (error) {
    console.error('[Startup error]', error.stack || error.message || error);
    process.exitCode = 1;
  }
}

start();

module.exports = {
  app,
  publishSpawn,
  checkDatabase
};
