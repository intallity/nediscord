const { app, BrowserWindow, session, desktopCapturer, ipcMain } = require('electron');
const path = require('path');
const fs = require('fs');
const os = require('os');
const https = require('https');
const { spawn } = require('child_process');

const GITHUB_REPO = 'intallity/nediscord';
const RAW_VERSION_URL = `https://raw.githubusercontent.com/${GITHUB_REPO}/main/version.json`;
const API_CONTENTS_URL = `https://api.github.com/repos/${GITHUB_REPO}/contents`;
const ENDPOINT_FILE = String(process.env.NEDISCORD_ENDPOINT_FILE || 'server.txt').replace(/^\/+/, '');
const ENDPOINT_URL = `https://raw.githubusercontent.com/${GITHUB_REPO}/main/${ENDPOINT_FILE}`;

// Игнорируем ошибки самоподписанного SSL-сертификата для чата
app.commandLine.appendSwitch('ignore-certificate-errors');

app.on('certificate-error', (event, _webContents, _url, _error, _certificate, callback) => {
  event.preventDefault();
  callback(true);
});

function getCfgPath() {
  return path.join(app.getPath('userData'), 'server-url.txt');
}

function getSavedUrl() {
  const cfgPath = getCfgPath();
  if (fs.existsSync(cfgPath)) {
    const u = fs.readFileSync(cfgPath, 'utf8').trim();
    if (u) return u;
  }
  return null;
}

function normalizeServerUrl(input) {
  let u = String(input || '').trim();
  if (!u) return 'https://localhost:3000';
  if (!/^https?:\/\//i.test(u)) {
    u = `https://${u}`;
  }
  try {
    const parsed = new URL(u);
    if (!parsed.port && !parsed.hostname.includes('.sslip.io')) {
      parsed.port = '3000';
    }
    return parsed.origin;
  } catch {
    return u;
  }
}

function compareVersions(a, b) {
  const pa = String(a || '0').replace(/^v/i, '').split('.').map(Number);
  const pb = String(b || '0').replace(/^v/i, '').split('.').map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const na = pa[i] || 0;
    const nb = pb[i] || 0;
    if (na > nb) return 1;
    if (na < nb) return -1;
  }
  return 0;
}

function fetchJson(url) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, {
      headers: { 'User-Agent': 'NeDiscord-Updater' },
      timeout: 5000
    }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        return resolve(fetchJson(res.headers.location));
      }
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error(`HTTP ${res.statusCode}`));
      }
      let body = '';
      res.on('data', (chunk) => { body += chunk; });
      res.on('end', () => {
        try { resolve(JSON.parse(body)); } catch (e) { reject(e); }
      });
    });
    req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
    req.on('error', reject);
  });
}

function fetchText(url) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, {
      headers: { 'User-Agent': 'NeDiscord-Updater', 'Cache-Control': 'no-cache' },
      timeout: 5000
    }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        return resolve(fetchText(res.headers.location));
      }
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error(`HTTP ${res.statusCode}`));
      }
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => { body += chunk; });
      res.on('end', () => resolve(body.trim()));
    });
    req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
    req.on('error', reject);
  });
}

// Адрес из репо имеет приоритет над локально сохранённым,
// если сервер переехал на новый динамический IP.
async function resolveServerUrl(saved) {
  try {
    const raw = await fetchText(`${ENDPOINT_URL}?t=${Date.now()}`);
    const firstLine = raw.split('\n').map((s) => s.trim()).find(Boolean);
    if (!firstLine) return { url: saved, changed: false };

    // Явный https://... не должен получать порт по умолчанию
    const toUrl = (s) => /^https?:\/\//i.test(s) ? new URL(s).origin : normalizeServerUrl(s);
    const fresh = toUrl(firstLine);
    const parsed = new URL(fresh);
    if (!['https:', 'http:'].includes(parsed.protocol) || !parsed.hostname || parsed.pathname !== '/') {
      return { url: saved, changed: false };
    }

    const current = saved ? toUrl(saved) : null;
    if (current === fresh) return { url: current, changed: false };

    fs.writeFileSync(getCfgPath(), fresh, 'utf8');
    return { url: fresh, changed: true, from: current };
  } catch {
    return { url: saved, changed: false };
  }
}

function downloadFile(url, dest, onProgress) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, {
      headers: { 'User-Agent': 'NeDiscord-Updater' }
    }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        return resolve(downloadFile(res.headers.location, dest, onProgress));
      }
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error(`HTTP ${res.statusCode}`));
      }
      const total = Number(res.headers['content-length'] || 0);
      let loaded = 0;
      const file = fs.createWriteStream(dest);
      res.on('data', (chunk) => {
        loaded += chunk.length;
        if (onProgress && total > 0) {
          onProgress(Math.round((loaded / total) * 100), loaded, total);
        }
      });
      res.pipe(file);
      file.on('finish', () => file.close(() => resolve(dest)));
      file.on('error', (err) => {
        fs.unlink(dest, () => {});
        reject(err);
      });
    });
    req.on('error', reject);
  });
}

async function checkForUpdate() {
  const current = app.getVersion();

  // 1) Пробуем version.json
  try {
    const info = await fetchJson(RAW_VERSION_URL);
    if (info && info.version && info.url && compareVersions(info.version, current) > 0) {
      return { version: info.version, url: info.url };
    }
  } catch {}

  // 2) Fallback: ищем NeDiscord-Setup-X.Y.Z.exe прямо в корне репозитория
  try {
    const items = await fetchJson(API_CONTENTS_URL);
    if (Array.isArray(items)) {
      let best = null;
      for (const it of items) {
        const m = String(it.name || '').match(/NeDiscord[-_ ]?Setup[-_ ]?v?(\d+\.\d+\.\d+)\.exe$/i);
        if (m && compareVersions(m[1], current) > 0) {
          if (!best || compareVersions(m[1], best.version) > 0) {
            best = { version: m[1], url: it.download_url };
          }
        }
      }
      if (best) return best;
    }
  } catch {}

  return null;
}

const SPLASH_HTML = `<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8" />
<title>NeDiscord</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    height: 100vh; display: flex; flex-direction: column; align-items: center; justify-content: center;
    background: radial-gradient(circle at 30% 20%, rgba(99,102,241,0.22), transparent 55%), #0c0f16;
    color: #eef2ff; user-select: none; -webkit-app-region: drag;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  .logo {
    width: 60px; height: 60px; border-radius: 18px;
    background: rgba(99,102,241,0.18); color: #818cf8;
    display: flex; align-items: center; justify-content: center;
    box-shadow: 0 0 36px rgba(99,102,241,0.35); margin-bottom: 18px;
    animation: pulse 1.8s infinite;
  }
  h1 { font-size: 22px; font-weight: 700; margin-bottom: 8px; }
  #status { font-size: 13px; color: #94a3b8; text-align: center; padding: 0 24px; min-height: 20px; }
  .bar-wrap {
    width: 240px; height: 6px; border-radius: 99px;
    background: rgba(255,255,255,0.08); margin-top: 16px; overflow: hidden; display: none;
  }
  .bar { height: 100%; width: 0%; background: linear-gradient(90deg, #6366f1, #a855f7); transition: width 0.12s linear; }
  @keyframes pulse {
    0%, 100% { transform: scale(1); }
    50% { transform: scale(1.06); }
  }
</style>
</head>
<body>
  <div class="logo">
    <svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>
    </svg>
  </div>
  <h1>NeDiscord</h1>
  <div id="status">Проверяем обновления от всевышнего Intally...</div>
  <div class="bar-wrap" id="bw"><div class="bar" id="bar"></div></div>
</body>
</html>`;

const CONNECT_HTML = `<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8" />
<title>NeDiscord — Подключение</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    height: 100vh; display: flex; align-items: center; justify-content: center;
    background: #0c0f16; color: #eef2ff;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  .card {
    width: 100%; max-width: 380px; background: #191f2e;
    border: 1px solid rgba(255,255,255,0.08); border-radius: 16px;
    padding: 26px; box-shadow: 0 20px 50px rgba(0,0,0,0.5);
  }
  h1 { font-size: 20px; margin-bottom: 6px; }
  p { font-size: 13px; color: #94a3b8; margin-bottom: 18px; }
  input {
    width: 100%; padding: 10px 12px; border-radius: 10px;
    background: #202739; border: 1px solid rgba(255,255,255,0.08);
    color: #eef2ff; font-size: 14px; outline: none; margin-bottom: 14px;
  }
  input:focus { border-color: #6366f1; }
  button {
    width: 100%; padding: 10px; border-radius: 10px; border: none;
    background: #6366f1; color: #fff; font-size: 14px; font-weight: 600; cursor: pointer;
  }
  button:hover { background: #818cf8; }
</style>
</head>
<body>
  <div class="card">
    <h1>NeDiscord</h1>
    <p>Введите IP или адрес сервера (например: <code>95.165.10.20</code> или <code>localhost</code>)</p>
    <form id="f">
      <input id="ip" type="text" placeholder="95.165.10.20:3000" autofocus required />
      <button type="submit">Подключиться</button>
    </form>
  </div>
  <script>
    const { ipcRenderer } = require('electron');
    document.getElementById('f').addEventListener('submit', (e) => {
      e.preventDefault();
      ipcRenderer.send('connect-server', document.getElementById('ip').value);
    });
  </script>
</body>
</html>`;

let mainWin = null;

function setSplashStatus(win, text, pct = null) {
  if (!win || win.isDestroyed()) return;
  const safe = JSON.stringify(text);
  const code = pct === null
    ? `document.getElementById('status').textContent = ${safe};`
    : `document.getElementById('status').textContent = ${safe}; document.getElementById('bw').style.display='block'; document.getElementById('bar').style.width='${pct}%';`;
  win.webContents.executeJavaScript(code).catch(() => {});
}

function createMainWindow(urlOverride = null) {
  const saved = urlOverride || process.env.NEDISCORD_URL || getSavedUrl();

  mainWin = new BrowserWindow({
    width: 1280,
    height: 820,
    minWidth: 880,
    minHeight: 600,
    backgroundColor: '#0c0f16',
    autoHideMenuBar: true,
    title: 'NeDiscord',
    webPreferences: {
      contextIsolation: false,
      nodeIntegration: !saved
    }
  });

  // Разрешаем микрофон, захват экрана и уведомления
  session.defaultSession.setPermissionRequestHandler((_webContents, permission, callback) => {
    const allowed = ['media', 'display-capture', 'mediaKeySystem', 'notifications', 'fullscreen', 'clipboard-read', 'clipboard-sanitized-write'];
    callback(allowed.includes(permission));
  });

  // Поддержка getDisplayMedia (показ экрана)
  session.defaultSession.setDisplayMediaRequestHandler(async (_request, callback) => {
    try {
      const screens = await desktopCapturer.getSources({ types: ['screen'] });
      if (screens.length > 0) {
        return callback({ video: screens[0] });
      }
      const windows = await desktopCapturer.getSources({ types: ['window'] });
      if (windows.length > 0) {
        return callback({ video: windows[0] });
      }
      callback({});
    } catch (err) {
      console.error('DisplayMedia error:', err);
      callback({});
    }
  });

  if (saved) {
    mainWin.loadURL(saved);
  } else {
    mainWin.loadURL(`data:text/html;charset=utf-8,${encodeURIComponent(CONNECT_HTML)}`).then(() => {
      fetchText(`${ENDPOINT_URL}?t=${Date.now()}`).then((raw) => {
        const firstLine = raw.split('\n').map((s) => s.trim()).find(Boolean);
        if (firstLine && mainWin && !mainWin.isDestroyed()) {
          mainWin.webContents.executeJavaScript(
            `const el = document.getElementById('ip'); if (el) el.value = ${JSON.stringify(firstLine)};`
          ).catch(() => {});
        }
      }).catch(() => {});
    }).catch(() => {});
  }
}

async function runStartup() {
  const splash = new BrowserWindow({
    width: 380,
    height: 270,
    frame: false,
    resizable: false,
    center: true,
    backgroundColor: '#0c0f16',
    webPreferences: { contextIsolation: true }
  });
  await splash.loadURL(`data:text/html;charset=utf-8,${encodeURIComponent(SPLASH_HTML)}`);

  let saved = process.env.NEDISCORD_URL || getSavedUrl();
  if (!process.env.NEDISCORD_URL && saved) {
    setSplashStatus(splash, 'Проверяю адрес сервера...');
    const resolved = await resolveServerUrl(saved);
    saved = resolved.url;
    if (resolved.changed) {
      setSplashStatus(splash, `Сервер переехал: ${saved}`);
    }
  }

  try {
    const update = await checkForUpdate();
    if (update) {
      setSplashStatus(splash, `Нашёл обновление v${update.version}, скачиваю...`, 0);
      const dest = path.join(os.tmpdir(), `NeDiscord-Setup-${update.version}.exe`);
      await downloadFile(update.url, dest, (pct, loaded, total) => {
        const mb = (loaded / 1048576).toFixed(1);
        const totMb = (total / 1048576).toFixed(1);
        setSplashStatus(splash, `Скачиваю v${update.version}: ${mb} / ${totMb} МБ (${pct}%)`, pct);
      });
      setSplashStatus(splash, 'Запускаем установщик...', 100);
      spawn(dest, [], { detached: true, stdio: 'ignore' }).unref();
      setTimeout(() => app.quit(), 600);
      return;
    } else {
      setSplashStatus(splash, 'У вас последняя версия. Запускаем...');
    }
  } catch {
    setSplashStatus(splash, 'Запускаем NeDiscord...');
  }

  setTimeout(() => {
    createMainWindow(saved);
    if (!splash.isDestroyed()) splash.close();
  }, 600);
}

ipcMain.on('connect-server', (_e, rawUrl) => {
  const url = normalizeServerUrl(rawUrl);
  fs.writeFileSync(getCfgPath(), url, 'utf8');
  if (mainWin) {
    mainWin.loadURL(url);
  }
});

app.whenReady().then(() => {
  runStartup();
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createMainWindow();
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
