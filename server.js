require('dotenv').config();

const http = require('http');
const https = require('https');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const express = require('express');
const compression = require('compression');
const multer = require('multer');
const { Server } = require('socket.io');
const { createDb } = require('./db');
const { startIpSync } = require('./ip-sync');

const PORT = Number(process.env.PORT) || 3000;
const USE_HTTPS = String(process.env.HTTPS || '').toLowerCase() === 'true';
const DB_PATH = process.env.DB_PATH || './data/nediscord.db';
const UPLOAD_DIR = process.env.UPLOAD_DIR || './data/uploads';
const MAX_UPLOAD_MB = Number(process.env.MAX_UPLOAD_MB) || 25;
const MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024;
const INVITE_CODE = (process.env.REGISTRATION_INVITE_CODE || '').trim();

let SESSION_SECRET = (process.env.SESSION_SECRET || '').trim();
if (!SESSION_SECRET) {
  const secretPath = path.join(path.dirname(DB_PATH), 'session.secret');
  if (fs.existsSync(secretPath)) {
    SESSION_SECRET = fs.readFileSync(secretPath, 'utf8').trim();
  } else {
    SESSION_SECRET = crypto.randomBytes(32).toString('hex');
    fs.mkdirSync(path.dirname(secretPath), { recursive: true });
    fs.writeFileSync(secretPath, SESSION_SECRET, 'utf8');
    console.log('[NeDiscord] Сгенерирован и сохранён постоянный SESSION_SECRET в ./data/session.secret');
  }
}

if (!fs.existsSync(UPLOAD_DIR)) {
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });
}

const db = createDb(DB_PATH);
const app = express();

async function getOrCreateCert() {
  const dataDir = path.dirname(DB_PATH);
  const keyPath = path.join(dataDir, 'key.pem');
  const certPath = path.join(dataDir, 'cert.pem');
  if (fs.existsSync(keyPath) && fs.existsSync(certPath)) {
    return {
      key: fs.readFileSync(keyPath),
      cert: fs.readFileSync(certPath)
    };
  }
  const selfsigned = require('selfsigned');
  const attrs = [{ name: 'commonName', value: 'NeDiscord' }];
  const pems = await selfsigned.generate(attrs, { days: 3650, keySize: 2048 });
  fs.writeFileSync(keyPath, pems.private);
  fs.writeFileSync(certPath, pems.cert);
  console.log('[NeDiscord] Сгенерирован самоподписанный SSL-сертификат в ./data/');
  return { key: pems.private, cert: pems.cert };
}

const server = USE_HTTPS
  ? https.createServer(app)
  : http.createServer(app);
const io = new Server(server, {
  maxHttpBufferSize: 1e6
});

app.use(compression());
app.use(express.json({ limit: '1mb' }));

// --- Утилиты безопасности и кук ---
const COOKIE_NAME = 'nediscord_session';

function parseCookies(cookieHeader) {
  const result = {};
  if (!cookieHeader) return result;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = decodeURIComponent(part.slice(idx + 1).trim());
    result[key] = val;
  }
  return result;
}

function signSession(userId) {
  const payload = Buffer.from(JSON.stringify({ uid: userId, iat: Date.now() })).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifySession(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return data && typeof data.uid === 'number' ? data.uid : null;
  } catch {
    return null;
  }
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  const parts = String(storedHash).split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(keyHex, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function setSessionCookie(res, userId) {
  const token = signSession(userId);
  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    path: '/',
    maxAge: 30 * 24 * 60 * 60 * 1000
  });
}

// --- Простой in-memory rate-limit ---
const rateBuckets = new Map();
function rateLimit(keyPrefix, maxHits, windowMs) {
  return (req, res, next) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const uid = req.user ? req.user.id : ip;
    const key = `${keyPrefix}:${uid}`;
    const now = Date.now();
    let bucket = rateBuckets.get(key);
    if (!bucket || now - bucket.start > windowMs) {
      bucket = { start: now, count: 0 };
      rateBuckets.set(key, bucket);
    }
    bucket.count += 1;
    if (bucket.count > maxHits) {
      return res.status(429).json({ error: 'Слишком много запросов. Подождите немного.' });
    }
    next();
  };
}

// Периодическая очистка rate-limit бакетов
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of rateBuckets.entries()) {
    if (now - v.start > 5 * 60 * 1000) rateBuckets.delete(k);
  }
}, 60 * 1000).unref();

// --- Middleware авторизации ---
function requireAuth(req, res, next) {
  const cookies = parseCookies(req.headers.cookie);
  const uid = verifySession(cookies[COOKIE_NAME]);
  if (!uid) return res.status(401).json({ error: 'Требуется авторизация' });
  const user = db.getUserById(uid);
  if (!user) return res.status(401).json({ error: 'Пользователь не найден' });
  req.user = user;
  next();
}

// --- Настройка Multer для загрузок ---
const ALLOWED_EXTS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg',
  '.mp4', '.webm', '.mov', '.mp3', '.ogg', '.wav', '.m4a',
  '.pdf', '.txt', '.md', '.json', '.csv', '.zip', '.7z', '.tar', '.gz',
  '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx'
]);

const INLINE_SAFE_MIMES = new Set([
  'image/png', 'image/jpeg', 'image/gif', 'image/webp',
  'video/mp4', 'video/webm',
  'audio/mpeg', 'audio/ogg', 'audio/wav', 'audio/mp4', 'audio/webm'
]);

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, UPLOAD_DIR),
  filename: (_req, file, cb) => {
    const ext = path.extname(file.originalname || '').toLowerCase();
    const safeExt = ALLOWED_EXTS.has(ext) ? ext : '';
    cb(null, `${crypto.randomUUID()}${safeExt}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: MAX_UPLOAD_BYTES, files: 5 },
  fileFilter: (_req, file, cb) => {
    const ext = path.extname(file.originalname || '').toLowerCase();
    if (!ALLOWED_EXTS.has(ext)) {
      return cb(new Error('Неподдерживаемый тип файла'));
    }
    cb(null, true);
  }
});

const avatarUpload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024, files: 1 },
  fileFilter: (_req, file, cb) => {
    const ok = ['image/png', 'image/jpeg', 'image/webp', 'image/gif'].includes(file.mimetype);
    if (!ok) return cb(new Error('Допустимы только изображения PNG, JPG, WEBP или GIF'));
    cb(null, true);
  }
});

// --- Присутствие и звонки в памяти ---
const onlineSockets = new Map(); // userId -> Set<socketId>
const activeCalls = new Map(); // convId -> { convId, type, participants: Map<userId, { muted, deafened, screenSharing }>, ringTimeout, ringingTargetId }

function getEffectivePresence(user) {
  const isOnline = onlineSockets.has(user.id) && onlineSockets.get(user.id).size > 0;
  if (!isOnline) return 'offline';
  if (user.presence_pref === 'invisible') return 'offline';
  return user.presence_pref || 'online';
}

function enrichUserWithPresence(user) {
  if (!user) return null;
  return { ...user, status: getEffectivePresence(user) };
}

function getCallSummary(convId) {
  const call = activeCalls.get(convId);
  if (!call) return null;
  const participants = [];
  for (const [uid, state] of call.participants.entries()) {
    const u = db.getUserById(uid);
    if (u) {
      participants.push({
        userId: uid,
        username: u.username,
        display_name: u.display_name,
        avatar_path: u.avatar_path,
        muted: Boolean(state.muted),
        deafened: Boolean(state.deafened),
        screenSharing: Boolean(state.screenSharing)
      });
    }
  }
  return {
    convId,
    active: participants.length > 0,
    participants
  };
}

function emitToUser(userId, event, data) {
  const set = onlineSockets.get(userId);
  if (!set) return;
  for (const sid of set) {
    io.to(sid).emit(event, data);
  }
}

function emitToConversation(convId, event, data) {
  const members = db.getConversationMembers(convId);
  for (const m of members) {
    emitToUser(m.id, event, data);
  }
}

function broadcastPresence(userId) {
  const user = db.getUserById(userId);
  if (!user) return;
  const status = getEffectivePresence(user);
  const friendIds = db.getFriendIds(userId);
  const payload = { userId, status, last_seen_at: user.last_seen_at, user: enrichUserWithPresence(user) };
  for (const fid of friendIds) {
    emitToUser(fid, 'presence:update', payload);
  }
  emitToUser(userId, 'presence:update', payload);
}

function leaveCall(userId, convId) {
  const call = activeCalls.get(convId);
  if (!call) return;
  if (!call.participants.has(userId)) return;
  call.participants.delete(userId);

  if (call.ringTimeout && call.participants.size === 0) {
    clearTimeout(call.ringTimeout);
    call.ringTimeout = null;
  }

  emitToConversation(convId, 'call:participant-left', { convId, userId });

  if (call.participants.size === 0) {
    if (call.ringingTargetId) {
      emitToUser(call.ringingTargetId, 'call:ended', { convId, reason: 'cancelled' });
    }
    activeCalls.delete(convId);
  }

  emitToConversation(convId, 'call:state', getCallSummary(convId) || { convId, active: false, participants: [] });
}

// --- API: Статусы (GIF/PNG из public/statuses) ---
app.get('/api/statuses', requireAuth, (_req, res) => {
  const dir = path.join(__dirname, 'public', 'statuses');
  if (!fs.existsSync(dir)) return res.json({ statuses: [] });
  const files = fs.readdirSync(dir)
    .filter((f) => /\.(gif|png|webp|jpg|jpeg)$/i.test(f))
    .map((f) => `/statuses/${encodeURIComponent(f)}`);
  res.json({ statuses: files });
});

// --- API: Конфиг и авторизация ---
app.get('/api/auth/config', (_req, res) => {
  const stunList = (process.env.STUN_URLS || 'stun:stun.l.google.com:19302')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const iceServers = stunList.map((url) => ({ urls: url }));
  if (process.env.TURN_URL) {
    iceServers.push({
      urls: process.env.TURN_URL.trim(),
      username: process.env.TURN_USER || '',
      credential: process.env.TURN_PASS || ''
    });
  }

  res.json({
    inviteRequired: Boolean(INVITE_CODE),
    maxUploadMb: MAX_UPLOAD_MB,
    iceServers
  });
});

app.post('/api/auth/register', rateLimit('auth', 15, 60 * 1000), (req, res) => {
  const { username, display_name, password, invite_code } = req.body || {};

  if (INVITE_CODE && String(invite_code || '').trim() !== INVITE_CODE) {
    return res.status(403).json({ error: 'Неверный код приглашения' });
  }

  const cleanUser = String(username || '').trim();
  const cleanName = String(display_name || '').trim() || cleanUser;
  const pass = String(password || '');

  if (!/^[a-zA-Z0-9_.-]{3,24}$/.test(cleanUser)) {
    return res.status(400).json({ error: 'Логин должен содержать 3–24 символа (латиница, цифры, _ . -)' });
  }
  if (cleanName.length < 1 || cleanName.length > 32) {
    return res.status(400).json({ error: 'Отображаемое имя должно быть от 1 до 32 символов' });
  }
  if (pass.length < 6 || pass.length > 128) {
    return res.status(400).json({ error: 'Пароль должен быть не короче 6 символов' });
  }

  if (db.getUserByUsername(cleanUser)) {
    return res.status(409).json({ error: 'Этот @username уже занят' });
  }

  const user = db.createUser({
    username: cleanUser,
    display_name: cleanName,
    password_hash: hashPassword(pass)
  });

  setSessionCookie(res, user.id);
  res.status(201).json({ user: enrichUserWithPresence(user) });
});

app.post('/api/auth/login', rateLimit('auth', 20, 60 * 1000), (req, res) => {
  const { username, password } = req.body || {};
  const cleanUser = String(username || '').trim();
  const pass = String(password || '');

  const record = db.getUserByUsername(cleanUser);
  if (!record || !verifyPassword(pass, record.password_hash)) {
    return res.status(401).json({ error: 'Неверный @username или пароль' });
  }

  setSessionCookie(res, record.id);
  const user = db.getUserById(record.id);
  res.json({ user: enrichUserWithPresence(user) });
});

app.post('/api/auth/logout', (req, res) => {
  res.clearCookie(COOKIE_NAME, { path: '/' });
  res.json({ ok: true });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json({ user: enrichUserWithPresence(req.user) });
});

// --- API: Профиль ---
app.patch('/api/profile', requireAuth, (req, res) => {
  const { display_name, bio, custom_status, custom_emoji, presence_pref, banner_color } = req.body || {};
  const updates = {};

  if (display_name !== undefined) {
    const val = String(display_name).trim();
    if (val.length < 1 || val.length > 32) {
      return res.status(400).json({ error: 'Имя должно быть от 1 до 32 символов' });
    }
    updates.display_name = val;
  }
  if (bio !== undefined) updates.bio = String(bio).slice(0, 300);
  if (custom_status !== undefined) updates.custom_status = String(custom_status).slice(0, 80);
  if (custom_emoji !== undefined) updates.custom_emoji = String(custom_emoji).slice(0, 128);
  if (presence_pref !== undefined && ['online', 'idle', 'dnd', 'invisible'].includes(presence_pref)) {
    updates.presence_pref = presence_pref;
  }
  if (banner_color !== undefined && /^#[0-9a-fA-F]{6}$/.test(banner_color)) {
    updates.banner_color = banner_color;
  }

  const updated = db.updateUserProfile(req.user.id, updates);
  broadcastPresence(req.user.id);
  res.json({ user: enrichUserWithPresence(updated) });
});

app.post('/api/profile/avatar', requireAuth, rateLimit('upload', 15, 60 * 1000), (req, res) => {
  avatarUpload.single('avatar')(req, res, (err) => {
    if (err) return res.status(400).json({ error: err.message || 'Ошибка загрузки аватара' });
    if (!req.file) return res.status(400).json({ error: 'Файл не выбран' });

    const avatarPath = `/api/avatars/${req.file.filename}`;
    const updated = db.updateUserProfile(req.user.id, { avatar_path: avatarPath });
    broadcastPresence(req.user.id);
    res.json({ user: enrichUserWithPresence(updated) });
  });
});

app.get('/api/avatars/:filename', requireAuth, (req, res) => {
  const safeName = path.basename(req.params.filename);
  const fullPath = path.join(UPLOAD_DIR, safeName);
  if (!fs.existsSync(fullPath)) return res.status(404).end();
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'private, max-age=86400');
  res.sendFile(path.resolve(fullPath));
});

// --- API: Пользователи и Друзья ---
app.get('/api/users/search', requireAuth, (req, res) => {
  const q = String(req.query.q || '').trim();
  if (q.length < 1) return res.json({ users: [] });
  const users = db.searchUsers(q, req.user.id).map(enrichUserWithPresence);
  res.json({ users });
});

app.get('/api/friends', requireAuth, (req, res) => {
  const data = db.getFriendsData(req.user.id);
  res.json({
    friends: data.friends.map(enrichUserWithPresence),
    incoming: data.incoming.map(enrichUserWithPresence),
    outgoing: data.outgoing.map(enrichUserWithPresence),
    blocked: data.blocked.map(enrichUserWithPresence)
  });
});

app.post('/api/friends/request', requireAuth, rateLimit('friend_req', 20, 60 * 1000), (req, res) => {
  const { userId } = req.body || {};
  const targetId = Number(userId);
  if (!targetId || targetId === req.user.id) {
    return res.status(400).json({ error: 'Некорректный пользователь' });
  }
  const target = db.getUserById(targetId);
  if (!target) return res.status(404).json({ error: 'Пользователь не найден' });

  const result = db.sendFriendRequest(req.user.id, targetId);
  if (result.error) return res.status(400).json({ error: result.error });

  emitToUser(req.user.id, 'friends:updated', {});
  emitToUser(targetId, 'friends:updated', { fromUser: enrichUserWithPresence(req.user), type: result.status });
  res.json(result);
});

app.post('/api/friends/accept', requireAuth, (req, res) => {
  const targetId = Number((req.body || {}).userId);
  if (!db.acceptFriendRequest(req.user.id, targetId)) {
    return res.status(400).json({ error: 'Заявка не найдена' });
  }
  emitToUser(req.user.id, 'friends:updated', {});
  emitToUser(targetId, 'friends:updated', { acceptedBy: enrichUserWithPresence(req.user) });
  broadcastPresence(req.user.id);
  broadcastPresence(targetId);
  res.json({ ok: true });
});

app.delete('/api/friends/:targetId', requireAuth, (req, res) => {
  const targetId = Number(req.params.targetId);
  db.removeFriendship(req.user.id, targetId);
  emitToUser(req.user.id, 'friends:updated', {});
  emitToUser(targetId, 'friends:updated', {});
  res.json({ ok: true });
});

app.post('/api/friends/block', requireAuth, (req, res) => {
  const targetId = Number((req.body || {}).userId);
  if (!targetId || targetId === req.user.id) return res.status(400).json({ error: 'Некорректный пользователь' });
  db.blockUser(req.user.id, targetId);
  emitToUser(req.user.id, 'friends:updated', {});
  emitToUser(targetId, 'friends:updated', {});
  res.json({ ok: true });
});

app.delete('/api/friends/block/:targetId', requireAuth, (req, res) => {
  const targetId = Number(req.params.targetId);
  db.unblockUser(req.user.id, targetId);
  emitToUser(req.user.id, 'friends:updated', {});
  res.json({ ok: true });
});

// --- API: Диалоги ---
function enrichConversation(conv) {
  if (!conv) return null;
  return {
    ...conv,
    members: (conv.members || []).map(enrichUserWithPresence),
    call: getCallSummary(conv.id)
  };
}

app.get('/api/conversations', requireAuth, (req, res) => {
  const list = db.listConversationsForUser(req.user.id).map(enrichConversation);
  res.json({ conversations: list });
});

app.post('/api/conversations/dm', requireAuth, (req, res) => {
  const targetId = Number((req.body || {}).userId);
  if (!targetId || targetId === req.user.id) return res.status(400).json({ error: 'Некорректный собеседник' });
  if (!db.areFriends(req.user.id, targetId)) {
    return res.status(403).json({ error: 'Написать можно только пользователю из списка друзей' });
  }
  const conv = db.getOrCreateDm(req.user.id, targetId);
  res.json({ conversation: enrichConversation(conv) });
});

app.post('/api/conversations/group', requireAuth, (req, res) => {
  const { name, memberIds } = req.body || {};
  const cleanName = String(name || '').trim();
  if (cleanName.length < 1 || cleanName.length > 48) {
    return res.status(400).json({ error: 'Название беседы должно быть от 1 до 48 символов' });
  }
  const validFriends = (Array.isArray(memberIds) ? memberIds : [])
    .map(Number)
    .filter((id) => id && id !== req.user.id && db.areFriends(req.user.id, id));

  if (validFriends.length === 0) {
    return res.status(400).json({ error: 'Выберите хотя бы одного друга для беседы' });
  }

  const conv = db.createGroupConversation(req.user.id, cleanName, validFriends);
  const enriched = enrichConversation(conv);
  for (const m of conv.members) {
    emitToUser(m.id, 'conversation:updated', { conversationId: conv.id });
  }
  res.status(201).json({ conversation: enriched });
});

app.patch('/api/conversations/:id', requireAuth, (req, res) => {
  const convId = Number(req.params.id);
  const conv = db.getConversationById(convId);
  if (!conv || conv.type !== 'group' || !db.isConversationMember(convId, req.user.id)) {
    return res.status(403).json({ error: 'Нет доступа к беседе' });
  }
  const cleanName = String((req.body || {}).name || '').trim();
  if (cleanName.length < 1 || cleanName.length > 48) {
    return res.status(400).json({ error: 'Название от 1 до 48 символов' });
  }
  db.renameGroupConversation(convId, cleanName);
  emitToConversation(convId, 'conversation:updated', { conversationId: convId });
  res.json({ ok: true });
});

app.post('/api/conversations/:id/members', requireAuth, (req, res) => {
  const convId = Number(req.params.id);
  const targetId = Number((req.body || {}).userId);
  const conv = db.getConversationById(convId);
  if (!conv || conv.type !== 'group' || !db.isConversationMember(convId, req.user.id)) {
    return res.status(403).json({ error: 'Нет доступа' });
  }
  if (!db.areFriends(req.user.id, targetId)) {
    return res.status(403).json({ error: 'Можно добавлять только друзей' });
  }
  db.addGroupMember(convId, targetId);
  emitToConversation(convId, 'conversation:updated', { conversationId: convId });
  res.json({ ok: true });
});

app.delete('/api/conversations/:id/members/:userId', requireAuth, (req, res) => {
  const convId = Number(req.params.id);
  const targetId = Number(req.params.userId);
  const conv = db.getConversationById(convId);
  if (!conv || conv.type !== 'group' || !db.isConversationMember(convId, req.user.id)) {
    return res.status(403).json({ error: 'Нет доступа' });
  }
  if (targetId !== req.user.id && conv.owner_id !== req.user.id) {
    return res.status(403).json({ error: 'Только создатель беседы может удалять участников' });
  }
  leaveCall(targetId, convId);
  db.removeGroupMember(convId, targetId);
  emitToUser(targetId, 'conversation:removed', { conversationId: convId });
  emitToConversation(convId, 'conversation:updated', { conversationId: convId });
  res.json({ ok: true });
});

app.post('/api/conversations/:id/hide', requireAuth, (req, res) => {
  const convId = Number(req.params.id);
  if (!db.isConversationMember(convId, req.user.id)) {
    return res.status(403).json({ error: 'Нет доступа' });
  }
  db.hideConversation(convId, req.user.id, 1);
  res.json({ ok: true });
});

app.get('/api/users/:id/shared-groups', requireAuth, (req, res) => {
  const targetId = Number(req.params.id);
  res.json({ groups: db.getSharedGroups(req.user.id, targetId) });
});

// --- API: Сообщения и файлы ---
function canPostInConversation(convId, userId) {
  const conv = db.getConversationById(convId);
  if (!conv || !db.isConversationMember(convId, userId)) return { ok: false, error: 'Нет доступа к диалогу' };
  if (conv.type === 'dm') {
    const members = db.getConversationMembers(convId);
    const other = members.find((m) => m.id !== userId);
    if (!other || !db.areFriends(userId, other.id)) {
      return { ok: false, error: 'Вы не можете писать этому пользователю, пока вы не друзья' };
    }
  }
  return { ok: true, conv };
}

app.get('/api/conversations/:id/messages', requireAuth, (req, res) => {
  const convId = Number(req.params.id);
  if (!db.isConversationMember(convId, req.user.id)) {
    return res.status(403).json({ error: 'Нет доступа' });
  }
  const beforeId = req.query.beforeId ? Number(req.query.beforeId) : null;
  const messages = db.getMessages(convId, { beforeId, limit: 50 });
  if (messages.length > 0 && !beforeId) {
    db.markRead(convId, req.user.id, messages[messages.length - 1].id);
  }
  res.json({ messages });
});

app.get('/api/conversations/:id/pins', requireAuth, (req, res) => {
  const convId = Number(req.params.id);
  if (!db.isConversationMember(convId, req.user.id)) {
    return res.status(403).json({ error: 'Нет доступа' });
  }
  res.json({ messages: db.getPinnedMessages(convId) });
});

app.get('/api/messages/search', requireAuth, (req, res) => {
  const q = String(req.query.q || '').trim();
  const convId = req.query.convId ? Number(req.query.convId) : null;
  if (q.length < 1) return res.json({ messages: [] });
  res.json({ messages: db.searchMessages(req.user.id, q, convId) });
});

app.post('/api/conversations/:id/messages', requireAuth, rateLimit('msg', 40, 10 * 1000), (req, res) => {
  const convId = Number(req.params.id);
  const check = canPostInConversation(convId, req.user.id);
  if (!check.ok) return res.status(403).json({ error: check.error });

  const { content, reply_to_id, attachments } = req.body || {};
  const text = String(content || '').trim();
  const attList = Array.isArray(attachments) ? attachments : [];
  if (!text && attList.length === 0) {
    return res.status(400).json({ error: 'Сообщение не может быть пустым' });
  }
  if (text.length > 4000) {
    return res.status(400).json({ error: 'Сообщение слишком длинное (макс. 4000 символов)' });
  }

  const msg = db.createMessage({
    conversationId: convId,
    senderId: req.user.id,
    content: text,
    replyToId: reply_to_id ? Number(reply_to_id) : null,
    attachments: attList
  });

  emitToConversation(convId, 'message:new', { conversationId: convId, message: msg });
  res.status(201).json({ message: msg });
});

app.post('/api/upload', requireAuth, rateLimit('upload', 20, 60 * 1000), (req, res) => {
  upload.array('files', 5)(req, res, (err) => {
    if (err) {
      return res.status(400).json({ error: err.message || 'Ошибка загрузки файла' });
    }
    const files = (req.files || []).map((f) => ({
      stored_name: f.filename,
      original_name: f.originalname,
      mime_type: f.mimetype || 'application/octet-stream',
      size_bytes: f.size
    }));
    res.json({ files });
  });
});

app.get('/api/files/:storedName', requireAuth, (req, res) => {
  const safeName = path.basename(req.params.storedName);
  const att = db.getAttachmentForUser(safeName, req.user.id);
  if (!att) return res.status(403).json({ error: 'Нет доступа к файлу' });

  const fullPath = path.join(UPLOAD_DIR, safeName);
  if (!fs.existsSync(fullPath)) return res.status(404).json({ error: 'Файл не найден' });

  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Type', att.mime_type || 'application/octet-stream');
  if (!INLINE_SAFE_MIMES.has(att.mime_type)) {
    const encoded = encodeURIComponent(att.original_name);
    res.setHeader('Content-Disposition', `attachment; filename*=UTF-8''${encoded}`);
  }
  res.sendFile(path.resolve(fullPath));
});

app.patch('/api/messages/:id', requireAuth, (req, res) => {
  const msgId = Number(req.params.id);
  const text = String((req.body || {}).content || '').trim();
  if (!text || text.length > 4000) return res.status(400).json({ error: 'Некорректный текст' });
  const updated = db.editMessage(msgId, req.user.id, text);
  if (!updated) return res.status(403).json({ error: 'Нельзя редактировать это сообщение' });
  emitToConversation(updated.conversation_id, 'message:updated', { conversationId: updated.conversation_id, message: updated });
  res.json({ message: updated });
});

app.delete('/api/messages/:id', requireAuth, (req, res) => {
  const msgId = Number(req.params.id);
  const deleted = db.deleteMessage(msgId, req.user.id);
  if (!deleted) return res.status(403).json({ error: 'Нельзя удалить это сообщение' });
  emitToConversation(deleted.conversation_id, 'message:updated', { conversationId: deleted.conversation_id, message: deleted });
  res.json({ message: deleted });
});

app.post('/api/messages/:id/pin', requireAuth, (req, res) => {
  const msgId = Number(req.params.id);
  const existing = db.getMessageById(msgId);
  if (!existing || !db.isConversationMember(existing.conversation_id, req.user.id)) {
    return res.status(403).json({ error: 'Нет доступа' });
  }
  const updated = db.togglePinMessage(msgId);
  emitToConversation(updated.conversation_id, 'message:updated', { conversationId: updated.conversation_id, message: updated });
  res.json({ message: updated });
});

app.post('/api/messages/:id/reactions', requireAuth, (req, res) => {
  const msgId = Number(req.params.id);
  const emoji = String((req.body || {}).emoji || '').trim();
  if (!emoji || emoji.length > 16) return res.status(400).json({ error: 'Некорректный эмодзи' });
  const existing = db.getMessageById(msgId);
  if (!existing || !db.isConversationMember(existing.conversation_id, req.user.id)) {
    return res.status(403).json({ error: 'Нет доступа' });
  }
  const updated = db.toggleReaction(msgId, req.user.id, emoji);
  emitToConversation(updated.conversation_id, 'message:updated', { conversationId: updated.conversation_id, message: updated });
  res.json({ message: updated });
});

app.post('/api/conversations/:id/read', requireAuth, (req, res) => {
  const convId = Number(req.params.id);
  const msgId = Number((req.body || {}).messageId || 0);
  if (!db.isConversationMember(convId, req.user.id)) return res.status(403).end();
  if (msgId > 0) db.markRead(convId, req.user.id, msgId);
  res.json({ ok: true });
});

// --- Socket.IO авторизация и события ---
io.use((socket, next) => {
  const cookies = parseCookies(socket.request.headers.cookie);
  const uid = verifySession(cookies[COOKIE_NAME]);
  if (!uid) return next(new Error('Unauthorized'));
  const user = db.getUserById(uid);
  if (!user) return next(new Error('Unauthorized'));
  socket.userId = user.id;
  next();
});

io.on('connection', (socket) => {
  const userId = socket.userId;
  if (!onlineSockets.has(userId)) onlineSockets.set(userId, new Set());
  onlineSockets.get(userId).add(socket.id);
  db.updateLastSeen(userId);
  broadcastPresence(userId);

  socket.on('typing', ({ convId, isTyping }) => {
    if (!convId || !db.isConversationMember(convId, userId)) return;
    const members = db.getConversationMembers(convId);
    for (const m of members) {
      if (m.id !== userId) {
        emitToUser(m.id, 'typing', { convId, userId, isTyping: Boolean(isTyping) });
      }
    }
  });

  // --- Звонки ---
  socket.on('call:join', ({ convId }) => {
    const check = canPostInConversation(convId, userId);
    if (!check.ok) {
      return socket.emit('call:error', { convId, error: check.error });
    }

    let call = activeCalls.get(convId);
    const isNewCall = !call;
    if (!call) {
      call = {
        convId,
        type: check.conv.type,
        participants: new Map(),
        ringTimeout: null,
        ringingTargetId: null
      };
      activeCalls.set(convId, call);
    }

    if (call.ringTimeout && call.ringingTargetId === userId) {
      clearTimeout(call.ringTimeout);
      call.ringTimeout = null;
      call.ringingTargetId = null;
    }

    const existingPeerIds = Array.from(call.participants.keys()).filter((id) => id !== userId);
    call.participants.set(userId, { muted: false, deafened: false, screenSharing: false });

    socket.emit('call:joined', {
      convId,
      existingPeerIds,
      call: getCallSummary(convId)
    });

    emitToConversation(convId, 'call:state', getCallSummary(convId));

    // Если это новый звонок в личке — звоним собеседнику с таймаутом 45 сек
    if (isNewCall && check.conv.type === 'dm') {
      const members = db.getConversationMembers(convId);
      const other = members.find((m) => m.id !== userId);
      if (other) {
        const caller = enrichUserWithPresence(db.getUserById(userId));
        call.ringingTargetId = other.id;
        emitToUser(other.id, 'call:incoming', { convId, caller });
        call.ringTimeout = setTimeout(() => {
          const c = activeCalls.get(convId);
          if (c && c.participants.size === 1 && c.participants.has(userId)) {
            emitToUser(other.id, 'call:ended', { convId, reason: 'missed' });
            emitToUser(userId, 'call:missed', { convId });
            leaveCall(userId, convId);
          }
        }, 45000);
      }
    }
  });

  socket.on('call:decline', ({ convId }) => {
    const call = activeCalls.get(convId);
    if (!call) return;
    if (call.ringTimeout) {
      clearTimeout(call.ringTimeout);
      call.ringTimeout = null;
    }
    call.ringingTargetId = null;
    for (const pid of call.participants.keys()) {
      emitToUser(pid, 'call:declined', { convId, byUserId: userId });
      leaveCall(pid, convId);
    }
  });

  socket.on('call:leave', ({ convId }) => {
    leaveCall(userId, convId);
  });

  socket.on('call:media-state', ({ convId, muted, deafened, screenSharing }) => {
    const call = activeCalls.get(convId);
    if (!call || !call.participants.has(userId)) return;
    const st = call.participants.get(userId);
    if (muted !== undefined) st.muted = Boolean(muted);
    if (deafened !== undefined) st.deafened = Boolean(deafened);
    if (screenSharing !== undefined) st.screenSharing = Boolean(screenSharing);
    emitToConversation(convId, 'call:state', getCallSummary(convId));
  });

  // --- WebRTC сигнализация ---
  socket.on('webrtc:offer', ({ convId, targetUserId, sdp }) => {
    emitToUser(targetUserId, 'webrtc:offer', { convId, fromUserId: userId, sdp });
  });

  socket.on('webrtc:answer', ({ convId, targetUserId, sdp }) => {
    emitToUser(targetUserId, 'webrtc:answer', { convId, fromUserId: userId, sdp });
  });

  socket.on('webrtc:ice', ({ convId, targetUserId, candidate }) => {
    emitToUser(targetUserId, 'webrtc:ice', { convId, fromUserId: userId, candidate });
  });

  socket.on('disconnect', () => {
    const set = onlineSockets.get(userId);
    if (set) {
      set.delete(socket.id);
      if (set.size === 0) {
        onlineSockets.delete(userId);
        db.updateLastSeen(userId);
        for (const [convId, call] of activeCalls.entries()) {
          if (call.participants.has(userId)) {
            leaveCall(userId, convId);
          }
        }
        broadcastPresence(userId);
      }
    }
  });
});

// Статика фронтенда с кэшированием
app.use(express.static(path.join(__dirname, 'public'), {
  maxAge: '1h',
  etag: true
}));

app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

(async () => {
  if (USE_HTTPS) {
    const creds = await getOrCreateCert();
    server.setSecureContext(creds);
  }
  server.listen(PORT, () => {
    const proto = USE_HTTPS ? 'https' : 'http';
    console.log(`[NeDiscord] Сервер запущен на ${proto}://localhost:${PORT}`);
    startIpSync();
  });
})();
