'use strict';

// Публикует текущий адрес сервера в txt-файл репозитория,
// откуда его забирает Electron-апдейтер на клиентах.

const REPO = (process.env.IP_REPO || 'intallity/nediscord').trim();
const BRANCH = (process.env.IP_BRANCH || 'main').trim();
const FILE_PATH = (process.env.IP_FILE || 'server.txt').trim().replace(/^\/+/, '');
const TOKEN = (process.env.GITHUB_TOKEN || '').trim();
const PUBLIC_ENDPOINT = (process.env.PUBLIC_ENDPOINT || '').trim();
const PORT = Number(process.env.PORT) || 3000;
const INTERVAL_MS = Math.max(1, Number(process.env.IP_SYNC_INTERVAL_MIN) || 5) * 60 * 1000;

const IP_SOURCES = [
  'https://api.ipify.org?format=json',
  'https://ipinfo.io/json',
  'https://api.myip.com',
  'https://icanhazip.com',
  'https://ifconfig.me/ip',
  'https://ident.me',
  'https://api.ipify.org'
];

function apiPath() {
  return FILE_PATH.split('/').map(encodeURIComponent).join('/');
}

async function fetchPublicIp() {
  for (const url of IP_SOURCES) {
    let controller;
    try {
      controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 4000);
      const res = await fetch(url, {
        signal: controller.signal,
        headers: { 'User-Agent': 'NeDiscord-IP-Sync' }
      });
      clearTimeout(timer);
      if (!res.ok) continue;
      const raw = (await res.text()).trim();
      let ip = raw;
      if (raw.startsWith('{')) {
        try {
          const data = JSON.parse(raw);
          ip = data.ip || data.query || data.ipAddress || data.ip_addr || '';
        } catch {
          ip = '';
        }
      }
      ip = String(ip).trim();
      if (/^(\d{1,3}\.){3}\d{1,3}$/.test(ip)) return ip;
    } catch {
      if (controller) clearTimeout(controller.signal);
    }
  }
  return null;
}

function desiredContent(ip) {
  // Явно заданный адрес (например, домен за Caddy) имеет приоритет.
  if (PUBLIC_ENDPOINT) return PUBLIC_ENDPOINT.replace(/\s+/g, '');
  return PORT === 443 ? ip : `${ip}:${PORT}`;
}

async function ghFetch(url, options = {}) {
  return fetch(url, {
    ...options,
    headers: {
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${TOKEN}`,
      'User-Agent': 'NeDiscord-IP-Sync',
      ...(options.headers || {})
    }
  });
}

async function readRemoteFile() {
  const url = `https://api.github.com/repos/${REPO}/contents/${apiPath()}?ref=${encodeURIComponent(BRANCH)}`;
  const res = await ghFetch(url);
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`GitHub GET ${res.status}`);
  const data = await res.json();
  let content = '';
  try {
    content = Buffer.from(data.content || '', 'base64').toString('utf8').trim();
  } catch {}
  return { sha: data.sha, content };
}

async function writeRemoteFile(content, sha) {
  const url = `https://api.github.com/repos/${REPO}/contents/${apiPath()}`;
  const body = {
    message: `chore: update server endpoint (${new Date().toISOString()})`,
    content: Buffer.from(`${content}\n`, 'utf8').toString('base64'),
    branch: BRANCH
  };
  if (sha) body.sha = sha;
  const res = await ghFetch(url, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  if (!res.ok) {
    throw new Error(`GitHub PUT ${res.status}: ${(await res.text()).slice(0, 200)}`);
  }
}

async function syncOnce() {
  if (!TOKEN) return { skipped: 'no-token' };
  const ip = await fetchPublicIp();
  if (!ip) return { error: 'Не удалось определить внешний IP' };

  const content = desiredContent(ip);
  const remote = await readRemoteFile();
  if (remote && remote.content === content) return { unchanged: true, content };

  await writeRemoteFile(content, remote && remote.sha);
  console.log(`[NeDiscord-IP] Адрес сервера опубликован: ${content}`);
  return { updated: true, content };
}

function startIpSync() {
  if (!TOKEN) {
    console.log('[NeDiscord-IP] GITHUB_TOKEN не задан — публикация адреса отключена');
    return;
  }
  const tick = () => syncOnce().catch((err) => {
    console.error('[NeDiscord-IP] Ошибка синхронизации:', err.message);
  });
  tick();
  setInterval(tick, INTERVAL_MS).unref();
}

module.exports = { startIpSync, syncOnce };
